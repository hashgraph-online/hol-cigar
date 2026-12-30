"""Optional caller-observed cached startup signals; no SDK/native imports.

Not live readiness, recovery duration/count, restart proof or physical store size.
Opaque epoch adjacency is private and breaks on gaps, invalidity and expiry.
"""

from __future__ import annotations

import math
import re
import threading
import time
import weakref
from collections.abc import Callable
from typing import Any, cast

__all__ = ("StartupLifecycleError", "StartupLifecycleObserver", "project_startup_values")
MAX = 2**53 - 1
PROFILE = "cigar.host-startup-lifecycle.v1"
FIELDS = (
    "protocol",
    "core_version",
    "epoch",
    "host",
    "port",
    "tokenizer",
    "max_frame_bytes",
    "max_response_bytes",
    "host_max_frame_bytes",
    "host_max_response_bytes",
    "execution",
    "requires_hol_services",
    "capabilities",
    "transport_limits",
    "storage",
)
TRANSPORT = (
    "max_connections",
    "max_connections_per_agent",
    "max_inbound_bytes",
    "max_outbound_bytes",
    "frame_timeout_ms",
    "write_timeout_ms",
    "response_timeout_ms",
)
NAMES = (
    "cached_handshake",
    "core_version_match",
    "startup_restored",
    "observed_epoch_transitions",
    "storage_mode_memory",
    "storage_mode_checkpoint",
    "storage_mode_rows",
    "capability_pressure",
    "capability_storage",
    "capability_rows",
)
FLAGS = ("snapshot", "closed", "expired", "invalid", "missing")
MODES = ("memory", "sqlite-checkpoint.v1", "sqlite-rows.v1")
VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:-[A-Za-z0-9.-]{1,32})?\Z")


class StartupLifecycleError(ValueError):
    pass


def require(condition: bool) -> None:
    if not condition:
        raise StartupLifecycleError("InvalidHostStartupReply")


def fields(value: Any, names: tuple[str, ...]) -> dict[str, Any]:
    require(type(value) is dict and len(value) <= len(names))
    owned = value.copy()
    require(len(owned) == len(names))
    require(all(type(k) is str for k in owned) and set(owned) == set(names))
    return cast(dict[str, Any], owned)


def version(value: Any) -> str:
    require(type(value) is str and len(value) <= 44 and VERSION.fullmatch(value) is not None)
    return cast(str, value)


def integer(value: Any) -> int:
    require(type(value) is int and 0 <= value <= MAX)
    return cast(int, value)


def _validate_startup(value: Any, expected: str) -> tuple[dict[str, int], str]:
    """Private validation result; caller-facing observer never exports epoch."""
    h = fields(value, FIELDS)
    require(type(h["protocol"]) is str and h["protocol"] == "cigar.context-broker.v1")
    require(type(h["host"]) is str and h["host"] == "127.0.0.1")
    require(type(h["execution"]) is str and h["execution"] == "single-owner-fair-dispatch")
    require(h["requires_hol_services"] is False)
    core = version(h["core_version"])
    epoch = h["epoch"]
    require(type(epoch) is str and len(epoch) == 64 and all(c in "0123456789abcdef" for c in epoch))
    require(1 <= integer(h["port"]) <= 65535)
    require(type(h["tokenizer"]) is str and 0 < len(h["tokenizer"]) <= 128 and h["tokenizer"].isascii())
    for key, value in (
        ("max_frame_bytes", 2 * 1024**2),
        ("max_response_bytes", 8 * 1024**2),
        ("host_max_frame_bytes", 32 * 1024**2),
        ("host_max_response_bytes", 64 * 1024**2),
    ):
        require(integer(h[key]) == value)
    limits = fields(h["transport_limits"], TRANSPORT)
    for value in limits.values():
        integer(value)
    features = h["capabilities"]
    require(type(features) is list and len(features) <= 64)
    features = features.copy()
    require(len(features) <= 64)
    require(all(type(x) is str and 0 < len(x) <= 128 and x.isascii() for x in features))
    require("mutual_grant_proof.v1" in features)
    storage = fields(h["storage"], ("mode", "restored"))
    require(type(storage["mode"]) is str and storage["mode"] in MODES and type(storage["restored"]) is bool)
    metrics = {
        "cached_handshake": 1,
        "core_version_match": int(core == expected),
        "startup_restored": int(storage["restored"]),
        "observed_epoch_transitions": 0,
        "storage_mode_memory": int(storage["mode"] == "memory"),
        "storage_mode_checkpoint": int(storage["mode"] == "sqlite-checkpoint.v1"),
        "storage_mode_rows": int(storage["mode"] == "sqlite-rows.v1"),
        "capability_pressure": int("pressure_diagnostics.v1" in features),
        "capability_storage": int("storage_diagnostics.v1" in features),
        "capability_rows": int("storage.sqlite-rows.v1" in features),
    }
    return metrics, epoch


class StartupLifecycleObserver:
    """One host stream and one cached observation, bounded weak Meter callbacks.

    expected version and Observation factory belong to caller configuration.
    No handshake collection/export occurs here; callbacks only read local state.
    """

    __slots__ = (
        "__bound",
        "__clock",
        "__epoch",
        "__expected",
        "__expires",
        "__failures",
        "__invalid",
        "__metrics",
        "__offered",
        "__state",
        "__transitions",
        "__ttl",
        "__weakref__",
        "_lock",
    )

    def __init__(
        self, expected_core_version: str, *, ttl_seconds: float = 30, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.__expected = version(expected_core_version)
        require(type(ttl_seconds) in (int, float) and math.isfinite(ttl_seconds) and 0 < ttl_seconds <= 3600)
        self._lock = threading.RLock()
        self.__epoch: str | None = None
        self.__metrics: dict[str, int] | None = None
        self.__transitions = 0
        self.__expires = 0.0
        self.__clock = clock
        self.__ttl = ttl_seconds
        self.__state = "never_seen"
        self.__offered = 0
        self.__invalid = 0
        self.__failures = 0
        self.__bound = False

    def __clear(self, state: str) -> None:
        self.__epoch = None
        self.__metrics = None
        self.__state = state

    def __now(self) -> float:
        value = self.__clock()
        require(type(value) in (int, float) and math.isfinite(value) and value >= 0)
        return value

    def __expire(self, now: float) -> None:
        if self.__metrics is not None and now >= self.__expires:
            self.__clear("expired")

    def offer(self, capabilities: Any = None) -> dict[str, Any]:
        with self._lock:
            self.__offered = min(MAX, self.__offered + 1)
            if self.__state == "closed":
                return self.diagnostics()
            try:
                now = self.__now()
                self.__expire(now)
                if capabilities is None:
                    self.__clear("missing")
                    return self.diagnostics()
                metrics, epoch = _validate_startup(capabilities, self.__expected)
                if self.__epoch is not None and epoch != self.__epoch:
                    self.__transitions = min(MAX, self.__transitions + 1)
                self.__epoch = epoch
                metrics["observed_epoch_transitions"] = self.__transitions
                self.__metrics = metrics
                self.__expires = now + self.__ttl
                self.__state = "observed"
            except Exception:
                self.__invalid = min(MAX, self.__invalid + 1)
                self.__clear("invalid")
            return self.diagnostics()

    def close(self) -> None:
        with self._lock:
            self.__clear("closed")

    def diagnostics(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema": PROFILE,
                "state": self.__state,
                "offered": self.__offered,
                "invalid": self.__invalid,
                "callback_failures": self.__failures,
                "observed_epoch_transitions": self.__transitions,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            try:
                if self.__state != "closed":
                    self.__expire(self.__now())
            except Exception:
                self.__clear("invalid")
            return {
                "schema": PROFILE,
                "state": self.__state,
                "available": self.__metrics is not None,
                "measures": dict(self.__metrics or {}),
            }

    def bind_meter(self, meter: Any, observation_factory: Any) -> tuple[Any, ...]:
        with self._lock:
            require(not self.__bound and self.__state != "closed")
            self.__bound = True
        reference = weakref.ref(self)
        instruments = []
        try:
            for name in NAMES + tuple("@" + x for x in FLAGS):
                metric = "cigar.host.startup." + ("available." + name[1:] if name.startswith("@") else name)
                instruments.append(
                    meter.create_observable_gauge(
                        metric,
                        unit="1" if name != "observed_epoch_transitions" else "{transition}",
                        callbacks=[startup_callback(reference, name, observation_factory)],
                    )
                )
            return tuple(instruments)
        except Exception:
            self._callback_failed()
            raise StartupLifecycleError("HostStartupObserverUnavailable") from None

    def _callback_failed(self) -> None:
        with self._lock:
            self.__failures = min(MAX, self.__failures + 1)
            self.__clear("closed")


def startup_callback(reference: weakref.ReferenceType[StartupLifecycleObserver], name: str, factory: Any) -> Any:
    busy = False
    lock = threading.Lock()

    def callback(options: Any = None) -> tuple[Any, ...]:
        nonlocal busy
        del options
        with lock:
            if busy:
                return ()
            busy = True
        owner = reference()
        try:
            snapshot: dict[str, Any] = (
                owner.snapshot() if owner is not None else {"state": "closed", "available": False, "measures": {}}
            )
            if name.startswith("@"):
                flag = name[1:]
                value = int(snapshot["available"]) if flag == "snapshot" else int(snapshot["state"] == flag)
            else:
                if not snapshot["available"]:
                    return ()
                value = snapshot["measures"][name]
            return (factory(value, attributes={}),)
        except Exception:
            if owner is not None:
                owner._callback_failed()
            return ()
        finally:
            with lock:
                busy = False

    return callback


def project_startup_values(value: Any) -> dict[str, Any]:
    allowed = tuple("cigar.host.startup." + x for x in NAMES) + tuple(
        "cigar.host.startup.available." + x for x in FLAGS
    )
    require(type(value) is dict and len(value) <= len(allowed))
    value = value.copy()
    require(len(value) <= len(allowed))
    require(all(type(k) is str for k in value) and set(value) <= set(allowed))
    for item in value.values():
        integer(item)
    flags = {x: value.get("cigar.host.startup.available." + x, 0) for x in FLAGS}
    require(all(x in (0, 1) for x in flags.values()))
    complete = all("cigar.host.startup.available." + x in value for x in FLAGS)
    available = complete and flags["snapshot"] == 1 and not any(flags[x] for x in FLAGS if x != "snapshot")
    measures = {}
    if available:
        for name in NAMES:
            key = "cigar.host.startup." + name
            if key in value:
                require(name == "observed_epoch_transitions" or value[key] in (0, 1))
                measures[name] = value[key]
    return {
        "schema": PROFILE,
        "available": available,
        "measures": measures,
        "unavailable": tuple(x for x in NAMES if x not in measures),
    }
