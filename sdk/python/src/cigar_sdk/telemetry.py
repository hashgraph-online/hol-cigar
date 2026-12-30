"""Bounded, content-free operation events. No exporter runs on a broker call path.

Drain batches into an application-owned telemetry thread/process. The optional
Meter bridge uses the OpenTelemetry API by structural typing, without installing
or configuring an SDK, exporter, resource detector or network endpoint.
"""

from __future__ import annotations

import math
import os
import threading
from collections import deque
from collections.abc import Callable
from types import CoroutineType
from typing import Any, Protocol

_MAX = 2**53 - 1
_OPERATIONS = frozenset(
    {
        "compile",
        "compile_selection",
        "capabilities",
        "revalidate",
        "explain",
        "citations",
        "source_revision",
        "propose_source",
        "proposal_status",
        "forget_proposal",
        "forget_ticket",
        "submit_answer",
        "other",
    }
)
_OUTCOME_CODES = {
    "ok": "success",
    "Busy": "overloaded",
    "Cancelled": "cancelled",
    "Timeout": "deadline",
    "Stale": "stale",
    "Expired": "expired",
    "AccessDenied": "denied",
    "Conflict": "conflict",
    "InvalidInput": "invalid",
    "Quota": "quota",
    "LimitExceeded": "quota",
    "Unavailable": "unavailable",
    "Integrity": "integrity",
    "BaseMismatch": "integrity",
    "Closed": "closed",
    "Transport": "transport",
    "IncompatibleWorker": "incompatible",
    "RequiredUnavailable": "selection",
    "BudgetUnsatisfiable": "selection",
    "Tokenizer": "selection",
}
_OUTCOMES = frozenset(_OUTCOME_CODES.values()) | {"other"}
_DISPATCH = frozenset({"not_sent", "unknown", "completed"})
_FIELDS = frozenset({"sequence", "operation", "outcome", "dispatch", "total_ms", "queue_us", "service_us", "pending"})


def _integer(value: Any, maximum: int = _MAX) -> bool:
    return type(value) is int and 0 <= value <= maximum


class LocalTelemetryBuffer:
    """Drop-new FIFO, 1..1024 events, fixed field/label vocabulary, fork guarded.

    A buffer may serve several clients in one process. Recording and draining
    hold a short internal lock; no caller callback or exporter holds that lock.
    """

    def __init__(self, capacity: int = 256) -> None:
        if type(capacity) is not int or not 1 <= capacity <= 1024:
            raise ValueError("InvalidTelemetryCapacity")
        self._capacity = capacity
        self._events: deque[dict[str, Any]] = deque()
        self._lock = threading.Lock()
        self._pid = os.getpid()
        self._sequence = 0
        self._dropped = 0
        self._capture_closed = False
        self._capture_failures = 0
        self._consumer: object | None = None

    def _claim_consumer(self, token: object) -> None:
        self._owner()
        with self._lock:
            if self._consumer is not None:
                raise ValueError("TelemetryConsumerAlreadyAttached")
            self._consumer = token

    def _release_consumer(self, token: object) -> None:
        self._owner()
        with self._lock:
            if self._consumer is token:
                self._consumer = None

    def _owner(self) -> None:
        if os.getpid() != self._pid:
            raise ValueError("ForkedTelemetryBuffer")

    def record(
        self,
        *,
        operation: str,
        outcome: str,
        dispatch: str,
        total_ms: float,
        queue_us: int | None,
        service_us: int | None,
        pending: int,
    ) -> None:
        """Never accepts payloads, tickets, labels or arbitrary attributes."""
        self._owner()
        with self._lock:
            previous_length = len(self._events)
            if self._sequence < _MAX:
                self._sequence += 1
            else:
                self._dropped = min(_MAX, self._dropped + 1)
                return
            if self._capture_closed or previous_length == self._capacity:
                self._dropped = min(_MAX, self._dropped + 1)
                return
            try:
                valid = (
                    type(total_ms) in {int, float}
                    and 0 <= total_ms <= 86_400_000
                    and math.isfinite(total_ms)
                    and (queue_us is None or _integer(queue_us))
                    and (service_us is None or _integer(service_us))
                    and _integer(pending, 128)
                    and type(operation) is str
                    and type(outcome) is str
                    and type(dispatch) is str
                    and dispatch in _DISPATCH
                )
                if not valid:
                    self._dropped = min(_MAX, self._dropped + 1)
                    return
                self._events.append(
                    {
                        "sequence": self._sequence,
                        "operation": operation if operation in _OPERATIONS else "other",
                        "outcome": _OUTCOME_CODES.get(outcome, "other"),
                        "dispatch": dispatch,
                        "total_ms": total_ms,
                        "queue_us": queue_us,
                        "service_us": service_us,
                        "pending": pending,
                    }
                )
            except Exception:
                # The short lock keeps a failed append from reaching a consumer.
                # Preserve older events; retain neither input nor exception text.
                if len(self._events) > previous_length:
                    self._events.pop()
                self._dropped = min(_MAX, self._dropped + 1)
                self._capture_failures = min(_MAX, self._capture_failures + 1)
                self._capture_closed = True

    def capture_diagnostics(self) -> dict[str, Any]:
        """Fixed-size capture fault state, separate from the stable buffer/batch schema."""
        self._owner()
        with self._lock:
            return {
                "schema": "cigar.telemetry-capture.v1",
                "circuit_open": self._capture_closed,
                "capture_failures": self._capture_failures,
            }

    def diagnostics(self) -> dict[str, Any]:
        self._owner()
        with self._lock:
            return {
                "schema": "cigar.telemetry-buffer.v1",
                "capacity": self._capacity,
                "queued": len(self._events),
                "observed": self._sequence,
                "dropped": self._dropped,
            }

    def drain(self, max_events: int = 64) -> dict[str, Any]:
        """Transfer ownership of a batch once. Dropped is a cumulative count."""
        return self._drain(max_events)

    def _drain(self, max_events: int, token: object | None = None) -> dict[str, Any]:
        self._owner()
        if type(max_events) is not int or not 1 <= max_events <= 1024:
            raise ValueError("InvalidTelemetryBatchLimit")
        with self._lock:
            if self._consumer is not None and self._consumer is not token:
                raise ValueError("TelemetryConsumerAttached")
            events = [self._events.popleft() for _ in range(min(max_events, len(self._events)))]
            return {"schema": "cigar.operation-telemetry.v1", "events": events, "dropped": self._dropped}


def validate_batch(batch: Any) -> dict[str, Any]:
    """Bounded closed-schema validation for a batch crossing a worker boundary.

    Python object graphs are trusted in-process; deserialize a bounded IPC frame
    before this function. No arbitrary text is returned or forwarded to a Meter.
    """
    if (
        type(batch) is not dict
        or set(batch) != {"schema", "events", "dropped"}
        or batch["schema"] != "cigar.operation-telemetry.v1"
        or not _integer(batch["dropped"])
        or type(batch["events"]) is not list
        or len(batch["events"]) > 1024
    ):
        raise ValueError("InvalidTelemetryBatch")
    previous = 0
    copied = []
    for event in batch["events"]:
        if (
            type(event) is not dict
            or set(event) != _FIELDS
            or not _integer(event["sequence"])
            or event["sequence"] <= previous
            or type(event["operation"]) is not str
            or event["operation"] not in _OPERATIONS
            or type(event["outcome"]) is not str
            or event["outcome"] not in _OUTCOMES
            or type(event["dispatch"]) is not str
            or event["dispatch"] not in _DISPATCH
            or not _integer(event["pending"], 128)
            or type(event["total_ms"]) not in {int, float}
            or not 0 <= event["total_ms"] <= 86_400_000
            or not math.isfinite(event["total_ms"])
            or any(event[key] is not None and not _integer(event[key]) for key in ("queue_us", "service_us"))
        ):
            raise ValueError("InvalidTelemetryBatch")
        previous = event["sequence"]
        copied.append(dict(event))
    return {"schema": batch["schema"], "events": copied, "dropped": batch["dropped"]}


class _Counter(Protocol):
    def add(self, amount: int, attributes: dict[str, str] | None = None) -> None: ...


class _Histogram(Protocol):
    def record(self, amount: float, attributes: dict[str, str] | None = None) -> None: ...


class TelemetryMeter(Protocol):
    def create_counter(self, name: str, unit: str = "", description: str = "") -> _Counter: ...
    def create_histogram(self, name: str, unit: str = "", description: str = "") -> _Histogram: ...


def _invoke(function: Callable[..., Any], *arguments: Any) -> None:
    result = function(*arguments)
    if result is not None:
        if isinstance(result, CoroutineType):
            result.close()
        raise ValueError("AsynchronousTelemetryInstrument")


class OpenTelemetryBridge:
    """Explicit consumer for one buffer stream; use on an isolated consumer.

    A thrown Meter error opens a permanent circuit. Failed/partially recorded
    batches are never retried; metric API calls are not atomic. This object does
    not promise an arbitrary synchronous exporter will return in bounded time.
    """

    def __init__(self, meter: TelemetryMeter) -> None:
        self._calls = meter.create_counter("cigar.client.operations", unit="{operation}")
        self._drops = meter.create_counter("cigar.client.telemetry.dropped", unit="{event}")
        self._total = meter.create_histogram("cigar.client.duration", unit="ms")
        self._queue = meter.create_histogram("cigar.client.queue.duration", unit="us")
        self._service = meter.create_histogram("cigar.client.service.duration", unit="us")
        self._pending = meter.create_histogram("cigar.client.pending", unit="{operation}")
        self._closed = False
        self._last_sequence = 0
        self._last_dropped = 0
        self._lock = threading.Lock()

    def record_batch(self, batch: Any) -> dict[str, Any]:
        data = validate_batch(batch)  # Validate the complete batch before any instrument call.
        if not self._lock.acquire(blocking=False):
            raise ValueError("TelemetryConsumerBusy")
        try:
            events = data["events"]
            if (events and events[0]["sequence"] <= self._last_sequence) or data["dropped"] < self._last_dropped:
                raise ValueError("RepeatedTelemetryBatch")
            if events:
                self._last_sequence = events[-1]["sequence"]
            recorded = 0
            failed = 0
            in_event = False
            if not self._closed:
                try:
                    difference = data["dropped"] - self._last_dropped
                    if difference:
                        _invoke(self._drops.add, difference)
                    for event in events:
                        in_event = True
                        attributes = {f"cigar.{key}": event[key] for key in ("operation", "outcome", "dispatch")}
                        _invoke(self._calls.add, 1, attributes)
                        _invoke(self._total.record, event["total_ms"], attributes)
                        if event["queue_us"] is not None:
                            _invoke(self._queue.record, event["queue_us"], attributes)
                        if event["service_us"] is not None:
                            _invoke(self._service.record, event["service_us"], attributes)
                        _invoke(self._pending.record, event["pending"], attributes)
                        recorded += 1
                        in_event = False
                except Exception:
                    self._closed = True
                    failed = int(in_event)
            self._last_dropped = data["dropped"]
            return {
                "schema": "cigar.telemetry-export.v1",
                "recorded": recorded,
                "partial": failed,
                "discarded": len(events) - recorded - failed,
                "circuit_open": self._closed,
            }
        finally:
            self._lock.release()
