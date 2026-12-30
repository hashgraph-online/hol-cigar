"""Real original POSIX peers; authentication only, no work/admission authority."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import tempfile
import time
from typing import Any
import unittest

import provider_launch_transport as transport
import provider_process as observer
import provider_signed_bridge as bridge

PROGRAM = "import socket,sys;print('ready',flush=True);data=sys.stdin.buffer.readline();s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.sendall(bytes.fromhex(data.decode().strip()));s.shutdown(socket.SHUT_WR) if sys.argv[2]=='half' else None;sys.stdin.buffer.read();s.close()"


class LaunchTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(prefix="cigar-peer-", dir="/private/tmp" if os.sys.platform == "darwin" else "/tmp")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.root.chmod(0o700)
        self.listener = transport.RootPeerTransport(self.root / "p.sock")
        self.addCleanup(self.listener.close)
        self.children: list[subprocess.Popen[bytes]] = []
        self.identities: dict[int, dict[str, Any]] = {}
        self.ready_bytes: dict[int, bytes] = {}
        configured = os.environ.get("CIGAR_PROVIDER_BRIDGE_RECORDS")
        self.records = Path(configured) / self._testMethodName if configured else self.root / "records"
        self.records.mkdir(mode=0o700)
        self.addCleanup(self.dispose)

    def retain(self, path: Path, body: bytes) -> dict[str, Any]:
        with path.open("xb") as stream:
            os.chmod(path, 0o600)
            stream.write(body)
        return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}

    def drain(self, stream: Any, prefix: bytes) -> bytes:
        body = bytearray(prefix)
        end = time.monotonic() + 5
        with selectors.DefaultSelector() as selected:
            selected.register(stream, selectors.EVENT_READ)
            while True:
                remaining = end - time.monotonic()
                self.assertGreater(remaining, 0, "OriginalFixtureStreamDeadline")
                self.assertTrue(selected.select(remaining), "OriginalFixtureStreamDeadline")
                chunk = os.read(stream.fileno(), min(4096, 65537 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                self.assertLessEqual(len(body), 65536, "OriginalFixtureStreamBound")
        return bytes(body)

    def dispose(self) -> None:
        for child in self.children:
            receipt: dict[str, Any] = {"test": self._testMethodName, "pid": child.pid,
                "argv": child.args, "observed_identity": self.identities.get(child.pid),
                "component_only": True, "cleanup_complete": False}
            try:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
                assert child.stdout is not None and child.stderr is not None
                receipt["stdout"] = self.retain(self.records / f"{child.pid}.stdout", self.drain(child.stdout, self.ready_bytes.get(child.pid, b"")))
                receipt["stderr"] = self.retain(self.records / f"{child.pid}.stderr", self.drain(child.stderr, b""))
            except BaseException as error:
                receipt["cleanup_error"] = type(error).__name__
                raise
            finally:
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        stream.close()
                receipt["returncode"] = child.returncode
                receipt["streams_closed"] = all(stream is None or stream.closed for stream in (child.stdin, child.stdout, child.stderr))
                receipt["cleanup_complete"] = child.returncode is not None and receipt["streams_closed"] and "cleanup_error" not in receipt
                self.retain(self.records / f"{child.pid}.terminal.json", json.dumps(receipt, sort_keys=True).encode() + b"\n")

    def peer(self, *, half_close: bool = True) -> tuple[subprocess.Popen[bytes], dict[str, Any]]:
        python = observer.executable(os.getpid())
        child = subprocess.Popen([str(python), "-I", "-B", "-c", PROGRAM, str(self.listener.path), "half" if half_close else "hold"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env={"PATH": "/usr/bin:/bin"})
        self.children.append(child)
        assert child.stdout is not None
        with selectors.DefaultSelector() as selected:
            selected.register(child.stdout, selectors.EVENT_READ)
            self.assertTrue(selected.select(5), "OriginalPeerReadyDeadline")
            ready = child.stdout.readline()
            self.ready_bytes[child.pid] = ready
            self.assertEqual(ready, b"ready\n")
        identity = bridge.identity_fields(observer.observe(child.pid))
        self.identities[child.pid] = identity
        return child, identity

    def send(self, child: subprocess.Popen[bytes], body: bytes) -> None:
        assert child.stdin is not None
        self.assertLessEqual(len(body), transport.LIMIT + 1)
        self.retain(self.records / f"{child.pid}.control", body)
        child.stdin.write(body.hex().encode() + b"\n")
        child.stdin.flush()

    def frame(self, nonce: str = "a" * 64) -> bytes:
        return bridge.canonical({"schema": "cigar.root-peer-frame.v1", "nonce": nonce, "payload": "original"})

    def test_real_original_peer(self) -> None:
        child, expected = self.peer()
        self.send(child, self.frame())
        result = self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)
        self.assertEqual(result["payload"], "original")
        self.assertIsNone(child.poll())

    def test_wrong_peer(self) -> None:
        child, _ = self.peer()
        self.send(child, self.frame())
        expected = bridge.identity_fields(observer.observe(os.getpid()))
        with self.assertRaisesRegex(ValueError, "OriginalAdmittedPeerRequired"):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)

    def test_changed_birth(self) -> None:
        child, expected = self.peer()
        expected = copy.deepcopy(expected)
        expected["birth"] = "0" * 64 if expected["birth"] != "0" * 64 else "1" * 64
        self.send(child, self.frame())
        with self.assertRaisesRegex(ValueError, "OriginalAdmittedPeerIdentityChanged"):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)

    def test_changed_argv(self) -> None:
        child, expected = self.peer()
        expected = copy.deepcopy(expected)
        expected["argv"][-1] += "x"
        self.send(child, self.frame())
        with self.assertRaisesRegex(ValueError, "OriginalAdmittedPeerIdentityChanged"):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)

    def test_oversize(self) -> None:
        child, expected = self.peer()
        self.send(child, b"x" * (transport.LIMIT + 1))
        with self.assertRaisesRegex(ValueError, "OriginalTransportFrameBound"):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)

    def test_noncanonical(self) -> None:
        child, expected = self.peer()
        self.send(child, b"{} \n")
        with self.assertRaisesRegex(ValueError, "CanonicalEncodingRequired"):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)

    def test_nonce_replay(self) -> None:
        child, expected = self.peer()
        self.send(child, self.frame())
        self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)
        with self.assertRaisesRegex(ValueError, "OriginalTransportNonceReplay"):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)

    def test_expired_before_accept(self) -> None:
        _, expected = self.peer()
        with self.assertRaises(ValueError):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() - 1)
        self.assertNotIn("a" * 64, self.listener.nonces)

    def test_trailing_frame(self) -> None:
        child, expected = self.peer()
        self.send(child, self.frame() + b"x")
        with self.assertRaisesRegex(ValueError, "OriginalTransportTrailingBytes"):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)

    def test_socket_path_replaced(self) -> None:
        _, expected = self.peer()
        os.rename(self.listener.path, self.root / "original.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as replacement:
            replacement.bind(str(self.listener.path))
            os.chmod(self.listener.path, 0o600)
            with self.assertRaisesRegex(ValueError, "OriginalSocketReplaced"):
                self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)
        self.assertIn("a" * 64, self.listener.nonces)

    def test_parent_mode_drift(self) -> None:
        _, expected = self.peer()
        # Trigger mode drift without granting access to any additional user.
        self.root.chmod(0o500)
        try:
            with self.assertRaisesRegex(ValueError, "RootPrivateSocketDirectoryRequired"):
                self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)
        finally:
            self.root.chmod(0o700)

    def test_no_half_close_original_deadline(self) -> None:
        child, expected = self.peer(half_close=False)
        self.send(child, self.frame())
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.listener.receive(expected, "a" * 64, original_deadline=started + 5)
        self.assertLess(time.monotonic() - started, 6)
        self.assertIn("a" * 64, self.listener.nonces)
        with self.assertRaisesRegex(ValueError, "OriginalTransportNonceReplay"):
            self.listener.receive(expected, "a" * 64, original_deadline=time.monotonic() + 5)


if __name__ == "__main__":
    unittest.main()
