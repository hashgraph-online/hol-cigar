"""Optional spawn-process consumer with bounded bytes and one batch in flight.

Never imported by broker paths. Meter factories are trusted application files;
this process isolates hangs and queues, not application privileges.
"""

from __future__ import annotations

import importlib.util
import json
import math
import multiprocessing
import os
import re
import sys
import threading
import time
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any

from cigar_sdk.telemetry import LocalTelemetryBuffer, OpenTelemetryBridge, validate_batch

_FRAME_ERRORS = (ValueError, UnicodeError, RecursionError)
_PROTOCOL = "cigar.telemetry-transport.v1"
_MAX_FRAME = 512 * 1024
_MAX = 2**53 - 1


def _integer(value: Any, maximum: int = _MAX) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("InvalidTelemetryFrame")
        result[key] = value
    return result


def _decode(frame: bytes, limit: int = _MAX_FRAME) -> Any:
    if type(frame) is not bytes or len(frame) > limit:
        raise ValueError("InvalidTelemetryFrame")
    try:
        return json.loads(frame.decode("utf-8"), object_pairs_hook=_pairs)
    except _FRAME_ERRORS:
        raise ValueError("InvalidTelemetryFrame") from None


def _encode(data: dict[str, Any], limit: int = _MAX_FRAME) -> bytes:
    frame = json.dumps(data, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(frame) > limit:
        raise ValueError("InvalidTelemetryFrame")
    return frame


def _result(value: Any, count: int) -> dict[str, Any]:
    if (
        type(value) is not dict
        or set(value) != {"schema", "recorded", "partial", "discarded", "circuit_open"}
        or value["schema"] != "cigar.telemetry-export.v1"
        or not _integer(value["recorded"], count)
        or not _integer(value["partial"], 1)
        or not _integer(value["discarded"], count)
        or type(value["circuit_open"]) is not bool
        or value["recorded"] + value["partial"] + value["discarded"] != count
        or (not value["circuit_open"] and (value["partial"] != 0 or value["discarded"] != 0))
    ):
        raise ValueError("InvalidTelemetryResult")
    return value


def _run_worker(connection: Connection, meter_module: str, resource: dict[str, str]) -> None:
    # Raw application/exporter output may contain credentials; diagnostics are
    # the fixed protocol classes instead. This changes only the new child.
    with open(os.devnull, "w") as sink:
        os.dup2(sink.fileno(), 1)
        os.dup2(sink.fileno(), 2)

    def send(value: dict[str, Any]) -> None:
        connection.send_bytes(_encode({"protocol": _PROTOCOL, **value}, 4096))

    try:
        spec = importlib.util.spec_from_file_location("cigar_application_telemetry", meter_module)
        if spec is None or spec.loader is None:
            raise ValueError("InvalidTelemetryFactory")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        bridge = OpenTelemetryBridge(module.create_telemetry_meter(dict(resource)))
    except BaseException:
        send({"kind": "failed", "reason": "startup"})
        connection.close()
        return
    send({"kind": "ready"})
    last_id = 0
    try:
        while True:
            value = _decode(connection.recv_bytes(_MAX_FRAME))
            if (
                type(value) is not dict
                or set(value) != {"protocol", "kind", "id", "batch"}
                or value["protocol"] != _PROTOCOL
                or value["kind"] != "batch"
                or not _integer(value["id"])
                or value["id"] <= last_id
            ):
                raise ValueError("InvalidTelemetryFrame")
            last_id = value["id"]
            send({"kind": "result", "id": last_id, "result": bridge.record_batch(value["batch"])})
    except EOFError:
        pass
    except BaseException:
        try:
            send({"kind": "failed", "reason": "protocol"})
        except OSError:
            pass
    finally:
        connection.close()


class IsolatedTelemetryExporter:
    """One spawned child, a controller and at most one bounded IPC writer.

    Use under a __main__ guard in executable applications. Call flush explicitly
    for best-effort API recording, then close; no automatic retries or delivery
    claims. The buffer remains usable/bounded after consumer failure or closure.
    """

    def __init__(
        self,
        buffer: LocalTelemetryBuffer,
        *,
        meter_module: str | Path,
        batch_size: int = 64,
        interval_ms: int = 250,
        timeout_ms: int = 5000,
    ) -> None:
        path = Path(meter_module)
        if (
            type(buffer) is not LocalTelemetryBuffer
            or not path.is_absolute()
            or not path.is_file()
            or len(str(path)) > 4096
            or not _integer(batch_size, 1024)
            or not batch_size
            or not _integer(interval_ms, 60_000)
            or interval_ms < 10
            or not _integer(timeout_ms, 30_000)
            or timeout_ms < 100
        ):
            raise ValueError("InvalidTelemetryConsumerOptions")
        buffer._owner()
        self._pid = os.getpid()
        self._buffer = buffer
        self._batch_size = batch_size
        self._interval = interval_ms / 1000
        self._timeout = timeout_ms / 1000
        from cigar_sdk.local_runtime import LOCAL_CONTEXT_CORE_VERSION

        version = LOCAL_CONTEXT_CORE_VERSION
        self._resource = {
            "sdk_language": "python",
            "sdk_version": version
            if re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-alpha\.[0-9]{1,4})?", version)
            else "unknown",
            "runtime_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        }
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._cleanup_lock = threading.Lock()
        self._writer: threading.Thread | None = None
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._state = "starting"
        self._reason: str | None = None
        self._submitted = self._recorded = self._partial = self._discarded = self._unknown = 0
        self._flight: tuple[int, int] | None = None
        self._cleanup_complete = False
        self._lease = object()
        self._ack_dropped = 0
        self._flight_dropped = 0
        context = multiprocessing.get_context("spawn")
        self._connection, child_connection = context.Pipe(duplex=True)
        self._process = context.Process(
            target=_run_worker,
            args=(child_connection, str(path), self._resource),
            name="cigar-telemetry-consumer",
            daemon=True,
        )
        try:
            buffer._claim_consumer(self._lease)
        except ValueError:
            self._connection.close()
            child_connection.close()
            self._process.close()
            raise
        try:
            self._process.start()
        except BaseException:
            self._connection.close()
            child_connection.close()
            buffer._release_consumer(self._lease)
            raise ValueError("TelemetryConsumerStartup") from None
        child_connection.close()
        self._thread = threading.Thread(target=self._run, name="cigar-telemetry-controller", daemon=True)
        try:
            self._thread.start()
        except RuntimeError:
            self._fail("startup")
            self._run()  # The stopped controller performs owned-resource cleanup.
            raise ValueError("TelemetryConsumerStartup") from None

    def _owner(self) -> None:
        if os.getpid() != self._pid:
            raise ValueError("ForkedTelemetryConsumer")

    def _fail(self, reason: str) -> None:
        with self._lock:
            if self._state not in {"closed", "failed"}:
                self._state = "failed"
                self._reason = reason
        self._stop.set()

    def _run(self) -> None:
        deadline = time.monotonic() + self._timeout
        writer: threading.Thread | None = None
        writer_failed = threading.Event()
        last_dropped = 0
        next_id = 0
        try:
            while not self._stop.is_set():
                if self._connection.poll(0.01):
                    value = _decode(self._connection.recv_bytes(4096), 4096)
                    if type(value) is not dict or value.get("protocol") != _PROTOCOL:
                        raise ValueError("InvalidTelemetryFrame")
                    if (
                        set(value) == {"protocol", "kind", "reason"}
                        and value["kind"] == "failed"
                        and value["reason"] in {"startup", "protocol"}
                    ):
                        self._fail(value["reason"])
                        break
                    with self._lock:
                        if (
                            self._state == "starting"
                            and set(value) == {"protocol", "kind"}
                            and value["kind"] == "ready"
                        ):
                            self._state = "ready"
                            deadline = math.inf
                        elif (
                            self._state == "ready"
                            and self._flight is not None
                            and set(value) == {"protocol", "kind", "id", "result"}
                            and value["kind"] == "result"
                            and type(value["id"]) is int
                            and value["id"] == self._flight[0]
                        ):
                            result = _result(value["result"], self._flight[1])
                            self._recorded = min(_MAX, self._recorded + result["recorded"])
                            self._partial = min(_MAX, self._partial + result["partial"])
                            self._discarded = min(_MAX, self._discarded + result["discarded"])
                            self._ack_dropped = self._flight_dropped
                            self._flight = None
                            deadline = math.inf
                            if result["circuit_open"]:
                                self._state = "failed"
                                self._reason = "meter"
                                self._stop.set()
                        else:
                            raise ValueError("InvalidTelemetryFrame")
                if writer_failed.is_set() or not self._process.is_alive():
                    self._fail("transport")
                    break
                if time.monotonic() >= deadline:
                    self._fail("timeout")
                    break
                with self._lock:
                    ready = self._state == "ready" and self._flight is None
                if ready:
                    if writer is not None:
                        writer.join(timeout=0.05)
                        if writer.is_alive():
                            # A valid complete reply proves the child read the
                            # batch, but don't create another writer until it exits.
                            continue
                        writer = None
                    with self._lock:
                        if self._stop.is_set():
                            break
                        batch = self._buffer._drain(self._batch_size, self._lease)
                        count = len(batch["events"])
                        if count or batch["dropped"] != last_dropped:
                            self._submitted = min(_MAX, self._submitted + count)
                            self._flight = (next_id + 1, count)
                            self._flight_dropped = batch["dropped"]
                    if count or batch["dropped"] != last_dropped:
                        try:
                            next_id += 1
                            if next_id > _MAX:
                                raise ValueError("InvalidTelemetryFrame")
                            frame = _encode(
                                {"protocol": _PROTOCOL, "kind": "batch", "id": next_id, "batch": validate_batch(batch)}
                            )
                        except Exception:
                            with self._lock:
                                self._discarded = min(_MAX, self._discarded + count)
                                self._flight = None
                            raise
                        last_dropped = batch["dropped"]
                        with self._lock:
                            if self._stop.is_set():
                                self._discarded = min(_MAX, self._discarded + count)
                                self._flight = None
                                break
                        deadline = time.monotonic() + self._timeout

                        def send(data: bytes = frame) -> None:
                            try:
                                self._connection.send_bytes(data)
                            except OSError:
                                writer_failed.set()

                        writer = threading.Thread(target=send, name="cigar-telemetry-writer", daemon=True)
                        self._writer = writer
                        writer.start()
                    else:
                        self._wake.wait(self._interval)
                        self._wake.clear()
        except OSError, EOFError:
            self._fail("transport")
        except Exception:
            self._fail("protocol")
        finally:
            with self._lock:
                if self._flight is not None:
                    self._unknown = min(_MAX, self._unknown + self._flight[1])
                    self._flight = None
            self._cleanup(time.monotonic() + 3)

    def _cleanup(self, deadline: float) -> bool:
        if not self._cleanup_lock.acquire(blocking=False):
            return False
        try:
            with self._lock:
                if self._cleanup_complete:
                    return True
            if self._process.is_alive():
                try:
                    self._process.terminate()
                except OSError:
                    pass  # Still attempt kill; don't lose ownership or the retry path.
            self._process.join(timeout=min(1, max(0, deadline - time.monotonic())))
            if self._process.is_alive():
                self._process.kill()
                self._process.join(timeout=min(1, max(0, deadline - time.monotonic())))
            if self._process.is_alive():
                return False
            if self._writer is not None:
                self._writer.join(timeout=max(0, deadline - time.monotonic()))
                if self._writer.is_alive():
                    return False
            # Never close/reuse an IPC descriptor while its writer is active.
            self._connection.close()
            self._process.close()
            self._buffer._release_consumer(self._lease)
            with self._lock:
                self._cleanup_complete = True
            return True
        except OSError, ValueError:
            return False
        finally:
            self._cleanup_lock.release()

    def diagnostics(self) -> dict[str, Any]:
        self._owner()
        with self._lock:
            return {
                "schema": "cigar.telemetry-consumer.v1",
                "state": self._state,
                "reason": self._reason,
                "in_flight": 0 if self._flight is None else self._flight[1],
                "submitted": self._submitted,
                "recorded": self._recorded,
                "partial": self._partial,
                "discarded": self._discarded,
                "unknown": self._unknown,
                "cleanup_complete": self._cleanup_complete,
                "buffer": self._buffer.diagnostics(),
                "resource": dict(self._resource),
            }

    def flush(self, timeout_ms: int = 5000) -> bool:
        """Bounded explicit wait for API recording, not collector delivery."""
        self._owner()
        if not _integer(timeout_ms, 30_000) or not timeout_ms:
            raise ValueError("InvalidTelemetryFlushTimeout")
        if not self._flush_lock.acquire(blocking=False):
            return False
        try:
            deadline = time.monotonic() + timeout_ms / 1000
            self._wake.set()
            while time.monotonic() < deadline:
                with self._lock:
                    state = self._state
                if state in {"failed", "closed"}:
                    return False
                # Observe flight and buffer under the same controller lock; no
                # sleep-based guess about a drain-before-send window.
                with self._lock:
                    snapshot = self._buffer.diagnostics()
                    if (
                        self._state == "ready"
                        and self._flight is None
                        and snapshot["queued"] == 0
                        and snapshot["dropped"] == self._ack_dropped
                    ):
                        return True
                time.sleep(0.01)
            return False
        finally:
            self._flush_lock.release()

    def close(self, timeout_ms: int = 5000) -> bool:
        self._owner()
        if not _integer(timeout_ms, 30_000) or not timeout_ms:
            raise ValueError("InvalidTelemetryCloseTimeout")
        with self._lock:
            if self._state != "failed":
                self._state = "closed"
        self._stop.set()
        self._wake.set()
        deadline = time.monotonic() + timeout_ms / 1000
        self._thread.join(timeout=max(0, deadline - time.monotonic()))
        if not self._thread.is_alive():
            self._cleanup(deadline)
        with self._lock:
            return self._cleanup_complete and not self._thread.is_alive()

    def __enter__(self) -> IsolatedTelemetryExporter:
        self._owner()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
