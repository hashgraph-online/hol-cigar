"""Persistent local Rust context graphs. No network, implicit ingestion, or downloads."""

from __future__ import annotations

import hashlib
import json
import math
import os
import select
import subprocess
import threading
import time
from annotationlib import Format
from collections.abc import Callable
from pathlib import Path
from types import FunctionType, TracebackType
from typing import TYPE_CHECKING, Any, Self, cast

if TYPE_CHECKING:
    import queue

    from cigar_sdk.broker_types import LocalBudgetPreflight, LocalModelBudget, LocalRankedExplanation
    from cigar_sdk.context_types import (
        LocalAnswerAssessment,
        LocalAnswerDraft,
        LocalAnswerPolicy,
        LocalCitation,
        LocalClaimReview,
        LocalContextDelta,
        LocalContextLimits,
        LocalContextPrompt,
        LocalContextRequest,
        LocalContextResult,
        LocalContextSnapshot,
        LocalDocument,
        LocalEdgeKind,
        LocalGraphStats,
        LocalRankedContextRequest,
        LocalSelectionExplanation,
        LocalSourceUpdate,
        LocalViewAssessment,
        LocalViewContext,
        LocalViewHandle,
        LocalViewResult,
        LocalViewSpec,
    )

import cigar_sdk.native_admission as _native_admission
from cigar_sdk.local_runtime import (
    LOCAL_CONTEXT_CORE_VERSION as LOCAL_CONTEXT_CORE_VERSION,
)
from cigar_sdk.local_runtime import (
    LOCAL_CONTEXT_PROTOCOL as LOCAL_CONTEXT_PROTOCOL,
)
from cigar_sdk.local_runtime import (
    LocalContextCapabilities as LocalContextCapabilities,
)
from cigar_sdk.local_runtime import (
    LocalContextError as LocalContextError,
)
from cigar_sdk.local_runtime import (
    LocalWorkerCapabilities as LocalWorkerCapabilities,
)
from cigar_sdk.local_runtime import (
    bundled_worker as _bundled_worker,
)
from cigar_sdk.local_runtime import (
    get_local_context_capabilities as get_local_context_capabilities,
)
from cigar_sdk.local_runtime import (
    resolve_local_worker,
)

_MAX_FRAME = 32 * 1024 * 1024
_MAX_RESPONSE = 64 * 1024 * 1024
_DIRECT_IO = os.name == "posix" and hasattr(select, "poll")
_WIRE_NAMES = (
    "LocalAnswerAssessment",
    "LocalAnswerDraft",
    "LocalAnswerPolicy",
    "LocalCitation",
    "LocalClaimReview",
    "LocalContextDelta",
    "LocalContextLimits",
    "LocalContextPrompt",
    "LocalContextRequest",
    "LocalRankedContextRequest",
    "LocalContextResult",
    "LocalContextSnapshot",
    "LocalDocument",
    "LocalEdgeKind",
    "LocalGraphStats",
    "LocalSelectionExplanation",
    "LocalSourceUpdate",
    "LocalViewAssessment",
    "LocalViewContext",
    "LocalViewHandle",
    "LocalViewResult",
    "LocalViewSpec",
)


class _ExchangeTimeout(Exception):
    pass


class _ExchangeFull(Exception):
    pass


_BROKER_WIRE_NAMES = ("LocalBudgetPreflight", "LocalModelBudget", "LocalRankedExplanation")


def _load_wire_types() -> dict[str, Any]:
    from cigar_sdk import broker_types, context_types

    # A fixed allowlist preserves runtime type exports and annotation identities.
    wire_types = {name: getattr(context_types, name) for name in _WIRE_NAMES}
    wire_types.update({name: getattr(broker_types, name) for name in _BROKER_WIRE_NAMES})
    globals().update(wire_types)
    return wire_types


def __getattr__(name: str) -> Any:
    if name == "queue":
        import queue

        globals()["queue"] = queue
        return queue
    if name not in _WIRE_NAMES and name not in _BROKER_WIRE_NAMES:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return _load_wire_types()[name]


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_WIRE_NAMES) | set(_BROKER_WIRE_NAMES) | {"queue"})


class _WorkerTransportError(LocalContextError):
    """Internal transfer witness; not part of the graph error API."""

    def __init__(self, code: str, dispatched: bool | None) -> None:
        super().__init__(code)
        self.dispatched = dispatched


class _WorkerChannel:
    """Private serialized worker transport shared by the graph and broker host.

    Owns process/PID/deadline/cleanup behavior; subclasses select only the reply codec.
    """

    # Broker graceful close and native admission need a portable I/O owner.
    _allow_direct_io = False

    def __init__(
        self,
        worker_path: str | Path | None,
        timeout: float,
        arguments: tuple[str, ...],
        native_admission: _native_admission.NativeAdmissionOptions | None = None,
    ) -> None:
        if type(timeout) not in (int, float) or not 0 < timeout <= threading.TIMEOUT_MAX or not math.isfinite(timeout):
            raise LocalContextError("InvalidInput")
        self._owner_pid = os.getpid()
        binary = resolve_local_worker(worker_path) if worker_path is not None else _bundled_worker()
        self._timeout = timeout
        self._closed = False
        self._closing = False
        self._grace_done = threading.Event()
        self._grace_started = False
        self._grace_error: BaseException | None = None
        self._grace_frame: bytes | None = None
        self._grace_transfer_started = False
        self._response_deadline = float("inf")
        self._io_cleanup_errors: list[str] = []
        self._io_streams_closed = False
        self._grace_cleanup_errors: list[str] = []
        self._cleanup_complete = False
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._response: queue.Queue[bytes | _WorkerTransportError | None] | None = None
        self._transfer_started = False
        self._next_id = 0
        self._direct_io = self._allow_direct_io and native_admission is None and _DIRECT_IO
        self._jobs: queue.Queue[tuple[bytes, queue.Queue[bytes | _WorkerTransportError | None]] | None] | None = None
        self._make_response: Callable[[], queue.Queue[bytes | _WorkerTransportError | None]] | None = None
        self._queue_empty: type[Exception] = _ExchangeTimeout
        self._queue_full: type[Exception] = _ExchangeFull
        if not self._direct_io:
            import queue

            self._jobs = queue.Queue(maxsize=1)
            self._make_response = lambda: queue.Queue(maxsize=1)
            self._queue_empty, self._queue_full = queue.Empty, queue.Full
        self._thread = threading.Thread(target=self._exchange_loop, name="cigar-context-stdio", daemon=True)
        self._native_attempt: _native_admission.Attempt | None = None
        self._native_initial_deadline: float | None = None
        native_window = None
        spawn_arguments = [str(binary), *arguments]
        if native_admission is not None:
            native_window, spawn_arguments, self._native_initial_deadline = _native_admission.prepare(
                native_admission, Path(binary), arguments
            )
        try:
            self._process = subprocess.Popen(
                spawn_arguments,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL if native_admission is None else subprocess.PIPE,
                shell=False,
                close_fds=True,
            )
        except OSError:
            raise LocalContextError("WorkerUnavailable") from None
        try:
            if native_admission is not None and native_window is not None:
                self._native_initial_deadline, self._native_attempt = _native_admission.admit(
                    self._process, native_admission, native_window, self._native_initial_deadline or 0
                )
            if self._direct_io:
                assert self._process.stdin is not None and self._process.stdout is not None
                os.set_blocking(self._process.stdin.fileno(), False)
                os.set_blocking(self._process.stdout.fileno(), False)
            else:
                self._thread.start()
        except BaseException as primary:
            try:
                if native_admission is None:
                    self.close()
                else:
                    deadline = getattr(primary, "native_admission_cleanup_deadline", None)
                    if deadline is None:
                        deadline = time.monotonic() + 5.0
                    self._abort_cleanup(deadline)
                    _native_admission.finish_failure(self._process, primary)
            except BaseException as secondary:
                cast(Any, primary).native_admission_cleanup_error = type(secondary).__name__
            raise

    def _exchange(self, frame: bytes, deadline: float) -> bytes | _WorkerTransportError | None:
        if not self._direct_io:
            assert self._jobs is not None and self._make_response is not None
            response = self._make_response()
            try:
                with self._state_lock:
                    if self._closed:
                        raise _WorkerTransportError("Closed", False)
                    if time.monotonic() >= deadline:
                        raise _WorkerTransportError("Timeout", False)
                    self._response = response
                    self._response_deadline = deadline
                    self._transfer_started = False
                    self._jobs.put_nowait((frame, response))
                return response.get(timeout=max(0.0, min(self._timeout, deadline - time.monotonic())))
            except self._queue_full:
                raise _ExchangeFull from None
            except self._queue_empty:
                raise _ExchangeTimeout from None

        # Lease independent descriptors under the close lock. Concurrent close
        # can close the unused buffered streams while these raw I/O handles stay
        # owned until this call finishes; descriptor reuse cannot redirect I/O.
        leased: list[int] = []
        try:
            if not self._close_lock.acquire(timeout=max(0.0, min(self._timeout, deadline - time.monotonic()))):
                raise LocalContextError("Busy")
            try:
                if self._closed:
                    return None
                assert self._process.stdin is not None and self._process.stdout is not None
                leased.append(os.dup(self._process.stdin.fileno()))
                leased.append(os.dup(self._process.stdout.fileno()))
            finally:
                self._close_lock.release()
            writer, reader = leased
            readiness = select.poll()

            def wait(descriptor: int, event: int) -> None:
                readiness.register(descriptor, event)
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise _ExchangeTimeout
                        # poll uses signed-int milliseconds, unlike Python's
                        # larger accepted threading timeout range.
                        if readiness.poll(min(2_147_483_647, math.ceil(remaining * 1000))):
                            return
                finally:
                    readiness.unregister(descriptor)

            sent = 0
            view = memoryview(frame)
            while sent < len(frame):
                if time.monotonic() >= deadline:
                    raise _ExchangeTimeout
                try:
                    written = os.write(writer, view[sent:])
                except BlockingIOError:
                    wait(writer, select.POLLOUT)
                    continue
                if not written:
                    return None
                sent += written
            result = bytearray()
            while len(result) <= _MAX_RESPONSE:
                if time.monotonic() >= deadline:
                    raise _ExchangeTimeout
                try:
                    chunk = os.read(reader, min(65536, _MAX_RESPONSE + 1 - len(result)))
                except BlockingIOError:
                    wait(reader, select.POLLIN)
                    continue
                if not chunk:
                    return None
                result.extend(chunk)
                if b"\n" in chunk:
                    if result.find(b"\n") != len(result) - 1:
                        return None
                    return bytes(result)
            return bytes(result)
        except (OSError, ValueError):  # fmt: skip
            return None
        finally:
            while leased:
                descriptor = leased.pop()
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    def _exchange_loop(self) -> None:
        stdin, stdout = self._process.stdin, self._process.stdout
        assert stdin is not None and stdout is not None
        jobs = self._jobs
        assert jobs is not None
        try:
            while not self._stop.is_set():
                try:
                    job = jobs.get(timeout=0.1)
                except self._queue_empty:
                    continue
                if job is None:
                    break
                frame, response = job
                with self._state_lock:
                    if self._closed:
                        break
                    if self._native_initial_deadline is not None:
                        self._response_deadline = min(self._response_deadline, self._native_initial_deadline)
                        self._native_initial_deadline = None
                    if time.monotonic() >= self._response_deadline:
                        response.put_nowait(_WorkerTransportError("Timeout", False))
                        continue
                    if frame == self._grace_frame:
                        self._grace_transfer_started = True
                    # Synchronize permission to attempt a write with close. Once
                    # granted, delivery is uncertain even if the write fails.
                    self._transfer_started = True
                first_native_input = self._native_attempt is not None and not self._native_attempt.writes[-1].get(
                    "sdk_init", False
                )
                attempt: dict[str, Any] | None = None
                if first_native_input and self._native_attempt is not None:
                    attempt = {
                        "sdk_init": True,
                        "bytes": len(frame),
                        "sha256": hashlib.sha256(frame).hexdigest(),
                        "started_ns": str(time.monotonic_ns()),
                        "accepted_bytes": None,
                        "flushed": False,
                    }
                    self._native_attempt.writes.append(attempt)
                try:
                    accepted = stdin.write(frame)
                    if attempt is not None:
                        attempt["accepted_bytes"] = accepted
                    stdin.flush()
                    if attempt is not None and self._native_attempt is not None:
                        attempt["flushed"] = True
                        attempt["finished_ns"] = str(time.monotonic_ns())
                        self._native_attempt.publish("first-init-attempt.json", _native_admission.canonical(attempt))
                        self._native_attempt.init_recorded = True
                    value = stdout.readline(_MAX_RESPONSE + 1)
                    if frame == self._grace_frame and stdout.read(1):
                        value = b""  # Close must end the original stream, without an extra frame.
                    with self._state_lock:
                        if response.empty():
                            response.put_nowait(value)
                except (OSError, ValueError) as primary:  # fmt: skip
                    if (
                        attempt is not None
                        and self._native_attempt is not None
                        and not self._native_attempt.init_recorded
                    ):
                        attempt["finished_ns"] = str(time.monotonic_ns())
                        attempt["error_class"] = type(primary).__name__
                        try:
                            self._native_attempt.publish(
                                "first-init-attempt.json", _native_admission.canonical(attempt)
                            )
                            self._native_attempt.init_recorded = True
                        except BaseException as secondary:
                            self._native_attempt.publication_errors.append(type(secondary).__name__)
                    with self._state_lock:
                        if response.empty():
                            response.put_nowait(None)
        finally:
            # Only the I/O owner closes buffered streams: another thread could
            # block indefinitely acquiring their internal locks during a write.
            for pipe in (stdin, stdout):
                try:
                    pipe.close()
                except (OSError, ValueError) as error:  # fmt: skip
                    self._io_cleanup_errors.append(type(error).__name__)
            self._io_streams_closed = all(getattr(pipe, "closed", False) is True for pipe in (stdin, stdout))

    def _ensure_process_owner(self) -> None:
        # Check before touching inherited locks, queues, pipes or the Popen object.
        if os.getpid() != self._owner_pid:
            raise LocalContextError("ForkedProcess")

    def _call(self, command: dict[str, Any]) -> Any:
        self._ensure_process_owner()
        deadline = time.monotonic() + self._timeout
        with self._state_lock:
            if self._closed or self._closing:
                raise _WorkerTransportError("Closed", False)
        if not self._lock.acquire(timeout=self._timeout):
            with self._state_lock:
                if self._closed or self._closing:
                    raise _WorkerTransportError("Closed", False)
            raise LocalContextError("Busy")
        try:
            with self._state_lock:
                if self._closed or self._closing:
                    raise _WorkerTransportError("Closed", False)
            return self._exchange_command_locked(command, deadline)
        finally:
            self._lock.release()

    def _exchange_command_locked(
        self, command: dict[str, Any], deadline: float, *, abort_on_failure: bool = True
    ) -> Any:
        try:
            if self._closed:
                raise LocalContextError("Closed")
            self._next_id = (self._next_id % 4_294_967_295) + 1
            try:
                frame = (
                    json.dumps(
                        {"id": self._next_id, "command": command},
                        ensure_ascii=False,
                        allow_nan=False,
                        separators=(",", ":"),
                    )
                    + "\n"
                ).encode("utf-8")
            except (ValueError, TypeError, UnicodeError, RecursionError):  # fmt: skip
                raise LocalContextError("InvalidInput") from None
            if command == {"op": "close"} and self._closing:
                self._grace_frame = frame
            if len(frame) > _MAX_FRAME:
                raise LocalContextError("LimitExceeded")
            try:
                value = self._exchange(frame, deadline)
            except _ExchangeFull:
                if abort_on_failure:
                    self.close()
                raise LocalContextError("Transport") from None
            except _ExchangeTimeout:
                if abort_on_failure:
                    self.close()
                raise LocalContextError("Timeout") from None
            except LocalContextError:
                # A lease-lock Busy response occurs before any I/O dispatch.
                raise
            except BaseException:
                # Interrupted raw I/O has an unknown framing/mutation outcome.
                # Never permit a subsequent request to reuse that stream.
                try:
                    self.close()
                except BaseException:
                    pass
                raise
            if isinstance(value, _WorkerTransportError):
                raise value
            if not value or len(value) > _MAX_RESPONSE or not value.endswith(b"\n"):
                if abort_on_failure:
                    self.close()
                raise LocalContextError("Transport")
            try:
                return self._decode_reply(self._load_reply(value), self._next_id)
            except (ValueError, TypeError, KeyError, RecursionError):  # fmt: skip
                if abort_on_failure:
                    self.close()
                raise LocalContextError("Transport") from None
        finally:
            with self._state_lock:
                self._response = None

    def _close_gracefully(self, timeout_seconds: float) -> None:
        """Broker-only close command; admission latch never holds the cleanup lock."""
        self._ensure_process_owner()
        if (
            type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 60
            or not math.isfinite(timeout_seconds)
        ):
            raise LocalContextError("InvalidInput")
        deadline = time.monotonic() + timeout_seconds
        with self._state_lock:
            leader = not self._grace_started
            if leader:
                if self._closed:
                    raise _WorkerTransportError("Closed", False)
                self._grace_started = True
                self._closing = True
        if not leader:
            if not self._grace_done.wait(timeout=max(0.0, deadline - time.monotonic())):
                raise _WorkerTransportError("Timeout", None)
            if self._grace_error is not None:
                raise self._grace_error
            return
        acquired = False
        try:
            acquired = self._lock.acquire(timeout=max(0.0, deadline - time.monotonic()))
            if not acquired:
                raise _WorkerTransportError("Timeout", False)
            if self._closed:
                raise _WorkerTransportError("Closed", False)
            if self._exchange_command_locked({"op": "close"}, deadline, abort_on_failure=False) is not None:
                raise _WorkerTransportError("Transport", None)
            with self._state_lock:
                self._closed = True
                self._stop.set()
            assert self._jobs is not None  # Graceful close uses the broker I/O owner.
            self._jobs.put_nowait(None)
            self._process.wait(timeout=max(0.0, deadline - time.monotonic()))
            self._thread.join(timeout=max(0.0, deadline - time.monotonic()))
            native_streams_closed = True
            if self._native_attempt is not None:
                native_streams_closed = _native_admission.finish_channel(self._process, self._native_attempt, deadline)
                self._native_attempt = None
            self._cleanup_complete = (
                native_streams_closed
                and self._process.returncode == 0
                and not self._thread.is_alive()
                and self._io_streams_closed
            )
            if not self._cleanup_complete or self._io_cleanup_errors or not self._io_streams_closed:
                raise _WorkerTransportError("Transport", None)
        except BaseException as error:
            if isinstance(error, subprocess.TimeoutExpired):
                error = _WorkerTransportError("Timeout", None if self._grace_transfer_started else False)
            elif (
                isinstance(error, LocalContextError)
                and not isinstance(error, _WorkerTransportError)
                and error.code in {"Transport", "Timeout"}
            ):
                error = _WorkerTransportError(error.code, None if self._grace_transfer_started else False)
            elif isinstance(error, OSError):
                error = _WorkerTransportError("Transport", None if self._grace_transfer_started else False)
            self._grace_error = error
            # Active-call failure can invoke close while still holding _lock.
            # We never hold _close_lock during drain or exchange.
            self._abort_cleanup(time.monotonic() + 5.0)
            raise error
        finally:
            if acquired:
                self._lock.release()
            self._grace_done.set()

    def _load_reply(self, value: bytes) -> Any:
        return json.loads(value)

    def _decode_reply(self, reply: Any, request_id: int) -> Any:
        if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
            raise ValueError
        if reply.get("id") != request_id:
            raise ValueError
        if reply["ok"]:
            return reply["result"]
        code = reply["error"]
        if code not in {
            "InvalidInput",
            "LimitExceeded",
            "RequiredUnavailable",
            "BudgetUnsatisfiable",
            "Tokenizer",
            "Integrity",
            "BaseMismatch",
        }:
            raise ValueError
        raise LocalContextError(code)

    def close(self) -> None:
        """Stop accepting work and attempt bounded cleanup without masking errors.

        If OS-level failures prevent completion, ``cleanup_complete`` stays false
        and another close() retries. Never operates on an inherited instance.
        """
        self._abort_cleanup()

    def _abort_cleanup(self, deadline: float | None = None) -> None:
        self._ensure_process_owner()
        if deadline is None and self._native_attempt is not None:
            deadline = self._native_attempt.cleanup_deadline()
        if deadline is None:
            self._close_lock.acquire()
        elif not self._close_lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            self._grace_cleanup_errors.append("CleanupLockTimeout")
            return
        try:
            if self._cleanup_complete:
                return
            with self._state_lock:
                self._closed = True
                self._stop.set()
                # A completed reply already queued wins over shutdown. Otherwise
                # wake the caller without waiting for its full request deadline.
                if self._response is not None and self._response.empty():
                    self._response.put_nowait(
                        _WorkerTransportError("Closed", None if self._transfer_started else False)
                    )
            if deadline is None:
                deadline = time.monotonic() + 5.0
            try:
                self._process.kill()
            except OSError:
                pass
            if self._jobs is not None:
                try:
                    self._jobs.put_nowait(None)
                except self._queue_full:
                    pass
            if self._thread.ident is not None:
                # The pipe owner wakes on EOF after kill. Joining it first avoids
                # Popen's timed wait polling while the process is still exiting.
                # Both operations retain the same single cleanup deadline.
                self._thread.join(timeout=max(0.0, deadline - time.monotonic()))
            try:
                self._process.wait(timeout=max(0.0, deadline - time.monotonic()))
            except OSError, subprocess.TimeoutExpired:
                pass
            try:
                reaped = self._process.poll() is not None
            except OSError:
                reaped = False
            if reaped and not self._thread.is_alive():
                # The original process is reaped and the I/O owner has stopped.
                # Retry failed pipe cleanup here, never while its buffers are owned.
                for pipe in (self._process.stdin, self._process.stdout):
                    if pipe is None or getattr(pipe, "closed", False) is True:
                        continue
                    try:
                        pipe.close()
                    except (OSError, ValueError):  # fmt: skip
                        pass
            self._io_streams_closed = all(
                pipe is None or getattr(pipe, "closed", False) is True
                for pipe in (self._process.stdin, self._process.stdout)
            )
            native_streams_closed = True
            if self._native_attempt is not None and reaped and not self._thread.is_alive():
                native_streams_closed = _native_admission.finish_channel(self._process, self._native_attempt, deadline)
                if native_streams_closed:
                    self._native_attempt = None
            self._cleanup_complete = (
                reaped and not self._thread.is_alive() and self._io_streams_closed and native_streams_closed
            )
        finally:
            self._close_lock.release()

    @property
    def cleanup_complete(self) -> bool:
        """Whether cleanup reaped the worker, joined I/O and closed its pipes.

        This does not prove a close acknowledgement or graceful worker exit.
        """
        self._ensure_process_owner()
        return self._cleanup_complete

    def __enter__(self) -> Self:
        self._ensure_process_owner()
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None
    ) -> None:
        self.close()


class LocalContextGraph(_WorkerChannel):
    """One graph, privacy domain, and bounded cache per worker process.

    Use a context manager or close(). ``worker_path`` is an explicit trusted executable;
    it is never searched in PATH. Calls are serialized. The timeout includes lock wait
    and pipe I/O. A lock-wait timeout does not interrupt another caller's operation.
    A transport timeout closes this graph, because mutation outcome may be unknown.
    Instances belong to the creating process; create a new graph after fork().
    """

    _allow_direct_io = True

    def __init__(
        self,
        domain: str,
        *,
        limits: LocalContextLimits | None = None,
        worker_path: str | Path | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._initialize(domain, limits=limits, worker_path=worker_path, timeout=timeout, native_admission=None)

    @classmethod
    def create_with_native_admission(
        cls,
        domain: str,
        *,
        native_admission: _native_admission.NativeAdmissionOptions,
        limits: LocalContextLimits | None = None,
        worker_path: str | Path | None = None,
        timeout: float = 30.0,
    ) -> Self:
        """Create a graph through an explicit, independently registered native admission."""
        if type(native_admission) is not dict:
            raise LocalContextError("InvalidInput")
        graph = cls.__new__(cls)
        graph._initialize(
            domain, limits=limits, worker_path=worker_path, timeout=timeout, native_admission=native_admission
        )
        return graph

    def _initialize(
        self,
        domain: str,
        *,
        limits: LocalContextLimits | None,
        worker_path: str | Path | None,
        timeout: float,
        native_admission: _native_admission.NativeAdmissionOptions | None,
    ) -> None:
        super().__init__(worker_path, timeout, (), native_admission)
        try:
            hello = self._call({"op": "init", "domain": domain, "limits": limits or {}})
            if (
                not isinstance(hello, dict)
                or hello.get("protocol") != LOCAL_CONTEXT_PROTOCOL
                or hello.get("core_version") != LOCAL_CONTEXT_CORE_VERSION
                or hello.get("max_frame_bytes") != _MAX_FRAME
                or hello.get("max_response_bytes") != _MAX_RESPONSE
            ):
                raise LocalContextError("IncompatibleWorker")
            capabilities = hello.get("capabilities", [])
            if not isinstance(capabilities, list) or any(not isinstance(item, str) for item in capabilities):
                raise LocalContextError("IncompatibleWorker")
            self._worker_features = tuple(sorted(set(capabilities)))
            self._supports_views = "context_views.v1" in capabilities
        except BaseException:
            self.close()
            raise

    def _call(self, command: dict[str, Any]) -> Any:
        observation_feature = (
            "budget_preflight.v1"
            if command.get("op") in {"preflight_budget", "preflight_view_budget"}
            else "ranked_explanation.v1"
            if command.get("op") in {"explain_ranked", "explain_ranked_view"}
            else None
        )
        if observation_feature is not None and observation_feature not in self.capabilities()["features"]:
            raise LocalContextError("IncompatibleWorker")
        request = command.get("request")
        if isinstance(request, dict) and request.get("selection_policy") == "ranked":
            if "selection_policy.ranked.v1" not in self.capabilities()["features"]:
                raise LocalContextError("IncompatibleWorker")
        return super()._call(command)

    def upsert(self, document: LocalDocument) -> bool:
        return cast(bool, self._call({"op": "upsert", "document": document}))

    def capabilities(self) -> LocalWorkerCapabilities:
        """Return negotiated features; this is not a release qualification claim."""
        self._ensure_process_owner()
        if self._closed:
            raise LocalContextError("Closed")
        return {
            "schema": "cigar.local-worker-capabilities.v1",
            "protocol": LOCAL_CONTEXT_PROTOCOL,
            "core_version": LOCAL_CONTEXT_CORE_VERSION,
            "features": list(self._worker_features),
            "max_frame_bytes": _MAX_FRAME,
            "max_response_bytes": _MAX_RESPONSE,
            "execution": "isolated-process-serialized",
            "authority": "trusted-host",
            "requires_hol_services": False,
        }

    def _view_call(self, command: dict[str, Any]) -> Any:
        if not self._supports_views:
            raise LocalContextError("IncompatibleWorker")
        if command["op"] == "explain_view":
            self._require_explanation()
        return self._call(command)

    def _require_explanation(self) -> None:
        if "selection_explanation.v1" not in self.capabilities()["features"]:
            raise LocalContextError("IncompatibleWorker")

    def create_view(self, spec: LocalViewSpec) -> LocalContextView:
        """Define/replace a host-owned view over this graph. Replacing revokes its old handles.

        Sources are indexed once. Keep the root graph and this method outside agent control;
        a view is not a sandbox or a replacement for authenticated CIGAR service capabilities.
        """
        handle = cast("LocalViewHandle", self._view_call({"op": "define_view", "spec": spec}))
        return LocalContextView(self, handle)

    def revoke_view(self, view_id: str) -> bool:
        """Revoke access through existing view handles without deleting shared source data."""
        return cast(bool, self._view_call({"op": "revoke_view", "view_id": view_id}))

    def replace_source(self, source: str, documents: list[LocalDocument]) -> LocalSourceUpdate:
        """Atomically replace one source; [] withdraws it. Hard edges remain fail-closed."""
        return cast("LocalSourceUpdate", self._call({"op": "replace_source", "source": source, "documents": documents}))

    def remove(self, node_id: str) -> bool:
        return cast(bool, self._call({"op": "remove", "node_id": node_id}))

    def link(self, from_id: str, to_id: str, kind: LocalEdgeKind) -> bool:
        return cast(bool, self._call({"op": "link", "from": from_id, "to": to_id, "kind": kind}))

    def unlink(self, from_id: str, to_id: str, kind: LocalEdgeKind) -> bool:
        return cast(bool, self._call({"op": "unlink", "from": from_id, "to": to_id, "kind": kind}))

    def compile(self, request: LocalContextRequest) -> LocalContextResult:
        """Return a verified snapshot and Rust-rendered data-role context (not instructions)."""
        return cast("LocalContextResult", self._call({"op": "compile", "request": request}))

    def explain(self, request: LocalContextRequest, snapshot: LocalContextSnapshot) -> LocalSelectionExplanation:
        """Recompile and explain an exact current snapshot. No rejected IDs or truth probabilities."""
        self._require_explanation()
        return cast(
            "LocalSelectionExplanation", self._call({"op": "explain", "request": request, "snapshot": snapshot})
        )

    def preflight_budget(self, request: LocalContextRequest, budget: LocalModelBudget) -> LocalBudgetPreflight:
        """Observe exact mandatory rendered tokens without retaining a context."""
        return cast(
            "LocalBudgetPreflight", self._call({"op": "preflight_budget", "request": request, "budget": budget})
        )

    def explain_ranked(
        self, request: LocalRankedContextRequest, snapshot: LocalContextSnapshot
    ) -> LocalRankedExplanation:
        """Observe known authorized supplied roots for an exact current ranked snapshot."""
        return cast(
            "LocalRankedExplanation", self._call({"op": "explain_ranked", "request": request, "snapshot": snapshot})
        )

    def chunks(self, document: LocalDocument, max_lines: int, overlap_lines: int = 0) -> list[LocalDocument]:
        return cast(
            "list[LocalDocument]",
            self._call({"op": "chunks", "document": document, "max_lines": max_lines, "overlap_lines": overlap_lines}),
        )

    def chunks_at_lines(self, document: LocalDocument, starts: list[int]) -> list[LocalDocument]:
        """Partition exact text at caller-supplied syntax boundaries. No parser, I/O or graph mutation."""
        if "document_boundaries.v1" not in self.capabilities()["features"]:
            raise LocalContextError("IncompatibleWorker")
        return cast(
            "list[LocalDocument]", self._call({"op": "chunks_at_lines", "document": document, "starts": starts})
        )

    def review_keys(self, draft: LocalAnswerDraft) -> list[str]:
        """Bind exact claims to their snapshot for a separate trusted reviewer; no truth judgment."""
        return cast(list[str], self._call({"op": "review_keys", "draft": draft}))

    def check_answer(
        self,
        request: LocalContextRequest,
        draft: LocalAnswerDraft,
        reviews: list[LocalClaimReview],
        policy: LocalAnswerPolicy | None = None,
    ) -> LocalAnswerAssessment:
        """Recompile current authorized context and enforce host-trusted claim reviews.

        Keep reviews/policy outside model control. Only display assessed claims on release.
        Confidence is telemetry, not permission. This does not run a semantic judge.
        """
        return cast(
            "LocalAnswerAssessment",
            self._call(
                {"op": "check_answer", "request": request, "draft": draft, "reviews": reviews, "policy": policy or {}}
            ),
        )

    def verify(self, snapshot: LocalContextSnapshot) -> LocalContextResult:
        return cast("LocalContextResult", self._call({"op": "verify", "snapshot": snapshot}))

    def prompt_view(self, snapshot: LocalContextSnapshot, max_tokens: int) -> LocalContextPrompt:
        """Compact data-role rendering; retain its citation map and the complete snapshot."""
        return cast(
            "LocalContextPrompt", self._call({"op": "prompt_view", "snapshot": snapshot, "max_tokens": max_tokens})
        )

    def verify_prompt(self, prompt: LocalContextPrompt, snapshot: LocalContextSnapshot) -> LocalContextPrompt:
        return cast("LocalContextPrompt", self._call({"op": "verify_prompt", "prompt": prompt, "snapshot": snapshot}))

    def resolve_citation(
        self, reference: str, prompt: LocalContextPrompt, snapshot: LocalContextSnapshot
    ) -> list[LocalCitation]:
        return cast(
            "list[LocalCitation]",
            self._call({"op": "resolve_citation", "reference": reference, "prompt": prompt, "snapshot": snapshot}),
        )

    def delta(self, base: LocalContextSnapshot, target: LocalContextSnapshot) -> LocalContextDelta:
        return cast("LocalContextDelta", self._call({"op": "delta", "base": base, "target": target}))

    def apply_delta(self, base: LocalContextSnapshot, delta: LocalContextDelta) -> LocalContextResult:
        return cast("LocalContextResult", self._call({"op": "apply_delta", "base": base, "delta": delta}))

    def stats(self) -> LocalGraphStats:
        return cast("LocalGraphStats", self._call({"op": "stats"}))

    def clear_cache(self) -> None:
        self._call({"op": "clear_cache"})


class LocalContextView:
    """A scoped facade sharing its owner's single worker/index and bounded call queue.

    Host-created views are logical source partitions within one trusted application.
    Do not give untrusted code the root graph, worker pipe, review authority or filesystem.
    Views are session-local; worker failure closes all of them without automatic retry.
    """

    def __init__(self, graph: LocalContextGraph, handle: LocalViewHandle) -> None:
        self._graph = graph
        self._handle = handle.copy()

    def compile(self, request: LocalContextRequest) -> LocalViewResult:
        """Compile authorized current sources; request access may narrow but cannot widen scope."""
        return cast(
            "LocalViewResult",
            self._graph._view_call({"op": "compile_view", "view": self._handle, "request": request}),
        )

    def explain(self, context: LocalViewContext) -> LocalSelectionExplanation:
        """Explain selected IDs only after revalidating this view and all its readable evidence."""
        return cast(
            "LocalSelectionExplanation",
            self._graph._view_call({"op": "explain_view", "view": self._handle, "context": context}),
        )

    def preflight_budget(self, request: LocalContextRequest, budget: LocalModelBudget) -> LocalBudgetPreflight:
        """Observe mandatory rendering in this current authorized view without a context."""
        return cast(
            "LocalBudgetPreflight",
            self._graph._view_call(
                {"op": "preflight_view_budget", "view": self._handle, "request": request, "budget": budget}
            ),
        )

    def explain_ranked(self, context: LocalViewContext) -> LocalRankedExplanation:
        """Observe supplied ranked roots only after current whole-view revalidation."""
        return cast(
            "LocalRankedExplanation",
            self._graph._view_call({"op": "explain_ranked_view", "view": self._handle, "context": context}),
        )

    def replace_source(self, source: str, documents: list[LocalDocument]) -> LocalSourceUpdate:
        """Atomically replace a writable source. Cross-source document ID collisions are denied."""
        return cast(
            "LocalSourceUpdate",
            self._graph._view_call(
                {"op": "replace_view_source", "view": self._handle, "source": source, "documents": documents}
            ),
        )

    def review_keys(self, draft: LocalAnswerDraft) -> list[str]:
        """Use context['snapshot']['id'] in the draft; these remain the legacy claim-review keys."""
        return self._graph.review_keys(draft)

    def check_answer(
        self,
        context: LocalViewContext,
        draft: LocalAnswerDraft,
        reviews: list[LocalClaimReview],
        policy: LocalAnswerPolicy | None = None,
    ) -> LocalViewAssessment:
        """Recompile and recheck current scope; every authorized source/edge change invalidates.

        Unrelated writes outside the view do not invalidate. Reviews/policy remain host-trusted.
        This transient assessment grants no external effect authority or durable approval.
        """
        return cast(
            "LocalViewAssessment",
            self._graph._view_call(
                {
                    "op": "check_view_answer",
                    "view": self._handle,
                    "context": context,
                    "draft": draft,
                    "reviews": reviews,
                    "policy": policy or {},
                }
            ),
        )


def _lazy_wire_annotations(original: Callable[[Format], dict[str, Any]]) -> Callable[[Format], dict[str, Any]]:
    def annotations(format: Format) -> dict[str, Any]:
        _load_wire_types()
        return original(format)

    return annotations


def _defer_wire_annotations() -> None:
    # Python 3.14's public annotation callback keeps normal introspection exact
    # while ordinary data calls avoid constructing unused TypedDict classes.
    for kind in (_WorkerChannel, LocalContextGraph, LocalContextView):
        for member in vars(kind).values():
            methods = (member.fget, member.fset, member.fdel) if isinstance(member, property) else (member,)
            for method in methods:
                if isinstance(method, FunctionType) and method.__annotate__ is not None:
                    method.__annotate__ = _lazy_wire_annotations(method.__annotate__)


_defer_wire_annotations()

# Preserve the module's historical star-import surface while keeping fixed wire
# names lazy for ordinary explicit imports and data calls.
__all__ = sorted(
    {name for name in globals() if not name.startswith("_")} | set(_WIRE_NAMES) | set(_BROKER_WIRE_NAMES) | {"queue"}
)
