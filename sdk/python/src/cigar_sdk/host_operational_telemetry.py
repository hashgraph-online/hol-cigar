"""Optional consumer-only logical host metrics; never imports or calls a SDK.

Pass separately obtained host diagnostics. They are not an atomic snapshot.
Missing replies clear old measurements; no physical disk, recovery or epoch data
is inferred. Meter calls may block: run this consumer in application isolation.
"""

from __future__ import annotations

import math
import threading
import time
import weakref
from collections.abc import Callable
from typing import Any, cast

MAX = 2**53 - 1
PROFILE = "cigar.host-operational-telemetry.v1"
TRANSPORT = ("connections", "inbound_bytes", "outbound_bytes")
COUNTER = ("limit", "used", "peak", "denied")
QUEUE = (
    "lanes",
    "host_jobs",
    "host_bytes",
    "agent_jobs",
    "agent_bytes",
    "host_job_limit",
    "host_byte_limit",
    "agent_job_limit",
    "agent_byte_limit",
)
RETAINED = (
    "grants",
    "sources",
    "tickets",
    "proposals",
    "staged_sources",
    "edge_endpoints",
    "ticket_bytes",
    "proposal_bytes",
    "staged_bytes",
    "source_bytes",
    "edge_bytes",
    "retained_limit",
)
CHECKPOINT = (
    "checkpoint_capture_us",
    "checkpoint_encode_us",
    "checkpoint_hash_us",
    "sqlite_statements_us",
    "durable_commit_us",
    "checkpoint_bytes",
    "receipt_bytes",
    "total_commit_path_us",
    "unattributed_us",
)
ROWS = (
    "row_encode_and_hash_us",
    "sqlite_statements_us",
    "durable_commit_us",
    "application_bytes",
    "source_rows_updated",
    "document_rows_updated",
    "receipt_bytes",
    "total_commit_path_us",
)
MODES = ("memory", "sqlite-checkpoint.v1", "sqlite-rows.v1")


class HostTelemetryError(ValueError):
    """Fixed content-free refusal code."""


def require(condition: bool) -> None:
    if not condition:
        raise HostTelemetryError("InvalidHostOperationalReply")


def object_fields(value: Any, fields: tuple[str, ...]) -> dict[str, Any]:
    # Exact built-in dict; subclasses/properties/custom mappings are not read.
    require(type(value) is dict and len(value) == len(fields))
    require(all(type(k) is str for k in value) and set(value) == set(fields))
    return cast(dict[str, Any], value)


def integer(value: Any) -> int:
    require(type(value) is int and 0 <= value <= MAX)
    return cast(int, value)


def unit(field: str) -> str:
    return (
        "us"
        if field.endswith("_us")
        else "By"
        if "bytes" in field or field.endswith("_byte_limit") or field == "retained_limit"
        else "{item}"
    )


def project_host_diagnostics(pressure: Any = None, storage: Any = None) -> dict[str, Any]:
    """Validate complete replies before returning a fixed-cardinality projection.

    None means unavailable, not zero. Host APIs expose privileged aggregate
    accounting; this function neither supplies authorization nor collects it.
    """
    measures = []

    def add(name: str, value: Any, u: str) -> None:
        measures.append({"name": name, "value": integer(value), "unit": u})

    available = {"pressure": pressure is not None, "storage": storage is not None, "commit": False}
    if pressure is not None:
        p = object_fields(pressure, ("schema", "transport", "queue", "retained"))
        require(type(p["schema"]) is str and p["schema"] == "cigar.pressure-diagnostics.v1")
        transport = object_fields(p["transport"], TRANSPORT)
        for lane in TRANSPORT:
            values = object_fields(transport[lane], COUNTER)
            values = {key: integer(values[key]) for key in COUNTER}
            require(values["used"] <= values["limit"] and values["peak"] <= values["limit"])
            for key in COUNTER:
                add(
                    "pressure.transport." + lane + "." + key,
                    values[key],
                    "{event}" if key == "denied" else "{connection}" if lane == "connections" else "By",
                )
        for group, fields in (("queue", QUEUE), ("retained", RETAINED)):
            values = object_fields(p[group], fields)
            for key in fields:
                add("pressure." + group + "." + key, values[key], unit(key))
    if storage is not None:
        s = object_fields(storage, ("schema", "mode", "mutation_and_index_us", "last_commit"))
        require(type(s["schema"]) is str and s["schema"] == "cigar.storage-diagnostics.v1")
        require(type(s["mode"]) is str and s["mode"] in MODES)
        add("storage.mutation_and_index_us", s["mutation_and_index_us"], "us")
        if s["last_commit"] is not None:
            require(s["mode"] != "memory")
            commit_fields: tuple[str, ...] = CHECKPOINT if s["mode"] == "sqlite-checkpoint.v1" else ROWS
            value = s["last_commit"]
            require(type(value) is dict and len(value) <= 9)
            require(all(type(k) is str for k in value))
            if s["mode"] == "sqlite-rows.v1" and type(value) is dict and "unattributed_us" in value:
                commit_fields = (*ROWS, "unattributed_us")
            values = object_fields(value, commit_fields)
            for key in commit_fields:
                add("storage.last_commit." + key, values[key], unit(key))
            available["commit"] = True
    require(len(measures) <= 43)
    return {"schema": PROFILE, "available": available, "measures": measures}


def instrument_inventory() -> tuple[tuple[str, str], ...]:
    """Static instruments: every name/unit is source-enrolled, never caller text."""
    result = []
    for lane in TRANSPORT:
        for key in COUNTER:
            result.append(
                (
                    "pressure.transport." + lane + "." + key,
                    "{event}" if key == "denied" else "{connection}" if lane == "connections" else "By",
                )
            )
    for group, fields in (("queue", QUEUE), ("retained", RETAINED)):
        result.extend(("pressure." + group + "." + key, unit(key)) for key in fields)
    result.append(("storage.mutation_and_index_us", "us"))
    result.extend(("storage.last_commit." + key, unit(key)) for key in dict.fromkeys(CHECKPOINT + ROWS))
    return tuple(result)


class HostOperationalTelemetry:
    """Optional observable-gauge callbacks over ONE expiring latest snapshot.

    observation_factory is normally opentelemetry.metrics.Observation. Dependency
    loading stays with the caller. Callbacks never poll native APIs or call an
    exporter. Provider/exporter failures outside these callbacks are NOT observed.
    A callback failure clears state permanently; callback reentry is refused.
    """

    def __init__(
        self,
        meter: Any,
        observation_factory: Any,
        *,
        ttl_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        require(type(ttl_seconds) in (int, float) and math.isfinite(ttl_seconds) and 0 < ttl_seconds <= 3600)
        self._lock = threading.RLock()
        self._latest = None
        self._expires = 0.0
        self._clock = clock
        self._ttl = ttl_seconds
        self._factory = observation_factory
        self._offered = 0
        self._dropped = 0
        self._invalid = 0
        self._callback_failures = 0
        self._closed = False
        self._busy = False
        self._instruments = []
        for name, u in instrument_inventory():
            self._instruments.append(
                meter.create_observable_gauge("cigar.host." + name, unit=u, callbacks=[self._callback(name)])
            )
        for name in AVAILABILITY:
            self._instruments.append(
                meter.create_observable_gauge(
                    "cigar.host.available." + name, unit="1", callbacks=[self._callback("@" + name)]
                )
            )

    def _now(self) -> float:
        value = self._clock()
        require(type(value) in (int, float) and math.isfinite(value) and value >= 0)
        return value

    def _clear(self) -> None:
        self._dropped = min(MAX, self._dropped + int(self._latest is not None))
        self._latest = None

    def offer(self, pressure: Any = None, storage: Any = None) -> dict[str, Any]:
        try:
            value = project_host_diagnostics(pressure, storage)
            now = self._now()
        except Exception:
            with self._lock:
                self._offered = min(MAX, self._offered + 1)
                self._invalid = min(MAX, self._invalid + 1)
                self._clear()
                self._dropped = min(MAX, self._dropped + 1)
            return self.diagnostics()
        with self._lock:
            self._offered = min(MAX, self._offered + 1)
            if self._closed:
                self._dropped = min(MAX, self._dropped + 1)
            else:
                self._clear()
                self._latest = value
                self._expires = now + self._ttl
        return self.diagnostics()

    def diagnostics(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema": PROFILE,
                "queued": int(self._latest is not None),
                "offered": self._offered,
                "dropped": self._dropped,
                "invalid": self._invalid,
                "callback_failures": self._callback_failures,
                "circuit_open": self._closed,
            }

    def close(self) -> None:
        with self._lock:
            self._clear()
            self._closed = True

    def _callback(self, name: str) -> Any:
        return gauge_callback(weakref.ref(self), name, self._factory)


AVAILABILITY = ("pressure", "storage", "commit", "checkpoint", "rows", "rows_unattributed")


def availability_value(latest: Any, name: str) -> int:
    if latest is None:
        return 0
    if name in ("pressure", "storage", "commit"):
        return int(latest["available"][name])
    names = {x["name"] for x in latest["measures"]}
    if name == "checkpoint":
        return int("storage.last_commit.checkpoint_capture_us" in names)
    rows = "storage.last_commit.row_encode_and_hash_us" in names
    return int(rows and (name == "rows" or "storage.last_commit.unattributed_us" in names))


def project_collected_values(values: Any) -> dict[str, Any]:
    """Dashboard projection of bounded scalar gauge values. Missing flags deny.

    Cumulative providers may keep stale raw points. Only explicit availability
    flags permit a logical value. No physical metrics or atomic sample inferred.
    """
    inventory = instrument_inventory()
    allowed = {"cigar.host." + x for x, u in inventory} | {"cigar.host.available." + x for x in AVAILABILITY}
    require(type(values) is dict and len(values) <= len(allowed))
    require(all(type(k) is str for k in values) and set(values) <= allowed)
    for value in values.values():
        integer(value)
    flags = {key: values.get("cigar.host.available." + key, 0) == 1 for key in AVAILABILITY}
    require(all(values.get("cigar.host.available." + key, 0) in (0, 1) for key in AVAILABILITY))
    commit = flags["storage"] and flags["commit"] and (flags["checkpoint"] != flags["rows"])
    measures = []
    unavailable = []
    for name, u in inventory:
        key = "cigar.host." + name
        live = flags["pressure"] if name.startswith("pressure.") else flags["storage"]
        if name.startswith("storage.last_commit."):
            field = name.rsplit(".", 1)[1]
            live = commit
            if field in set(CHECKPOINT) - set(ROWS) - {"unattributed_us"}:
                live = live and flags["checkpoint"]
            elif field in set(ROWS) - set(CHECKPOINT):
                live = live and flags["rows"]
            elif field == "unattributed_us":
                live = live and (flags["checkpoint"] or flags["rows_unattributed"])
        if live and key in values:
            measures.append({"name": name, "value": values[key], "unit": u})
        else:
            unavailable.append(name)
    return {
        "schema": PROFILE,
        "available": {"pressure": flags["pressure"], "storage": flags["storage"], "commit": commit},
        "measures": measures,
        "unavailable": unavailable,
    }


def gauge_callback(reference: Any, name: str, factory: Any) -> Any:
    # Captures only a weak owner and caller's stateless Observation constructor.
    def callback(options: Any = None) -> tuple[Any, ...]:
        del options
        owner = reference()
        if owner is None:
            try:
                return (factory(0, attributes={}),) if name.startswith("@") else ()
            except Exception:
                return ()
        with owner._lock:
            if owner._busy:
                return ()
            if owner._closed and not name.startswith("@"):
                return ()
            owner._busy = True
        try:
            now = 0 if owner._closed else owner._now()
            with owner._lock:
                if owner._latest is not None and now >= owner._expires:
                    owner._clear()
                latest = None if owner._closed else owner._latest
                if name.startswith("@"):
                    value = availability_value(latest, name[1:])
                else:
                    if latest is None:
                        return ()
                    item = next((x for x in latest["measures"] if x["name"] == name), None)
                    if item is None:
                        return ()
                    value = item["value"]
            observation = factory(value, attributes={})
            with owner._lock:
                if owner._closed and not name.startswith("@"):
                    return ()
            return (observation,)
        except Exception:
            with owner._lock:
                owner._callback_failures = min(MAX, owner._callback_failures + 1)
                owner._clear()
                owner._closed = True
            return ()
        finally:
            with owner._lock:
                owner._busy = False

    return callback
