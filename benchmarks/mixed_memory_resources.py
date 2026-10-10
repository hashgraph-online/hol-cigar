"""Diagnostic-only Node snapshots alongside the unchanged mixed-client workload.

Missing public SDK counters are null, never fabricated zeros. Socket/listener/
timer ownership is explicitly unobserved. Samples cannot qualify endurance or
memory retention. No forced GC, private handles, snapshots or content capture.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from typing import Any, cast

from broker_soak import Soak

MAX_SAMPLE_BYTES = 64 * 1024
TRANSPORT_PROFILE = "cigar.mixed-memory.transport-observed.v1"
TRANSPORT_KINDS = {"sockets", "timers", "abort_listeners", "event_handlers", "write_callbacks"}


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def closed(value: Any, fields: set[str]) -> dict[str, Any]:
    require(type(value) is dict and set(value) == fields, "ResourceSampleFields")
    return cast(dict[str, Any], value)


def counter(value: Any) -> None:
    require(type(value) is int and 0 <= value <= 2**53 - 1, "ResourceSampleCounter")


def unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, "ResourceSampleDuplicateField")
        result[key] = value
    return result


def transport_counts(value: Any) -> dict[str, Any]:
    result = closed(value, TRANSPORT_KINDS)
    for number in result.values():
        counter(number)
    return result


def validate_transport(value: Any) -> None:
    v = closed(value, {"schema", "enabled", "scope", "coverage_complete", "saturated",
                       "omitted_socket_observations", "active", "peak", "tracked_active", "tracked_peak"})
    require(v["schema"] == "cigar.client-transport-ownership.v1" and v["enabled"] is True
            and v["scope"] == "individual_client_registered_resources"
            and type(v["coverage_complete"]) is bool and type(v["saturated"]) is bool,
            "ResourceSampleTransportSchema")
    counter(v["omitted_socket_observations"])
    active, peak = transport_counts(v["tracked_active"]), transport_counts(v["tracked_peak"])
    require(all(active[k] <= peak[k] for k in TRANSPORT_KINDS), "ResourceSampleTransportPeak")
    if v["coverage_complete"]:
        require(v["saturated"] is False and v["omitted_socket_observations"] == 0
                and transport_counts(v["active"]) == active and transport_counts(v["peak"]) == peak,
                "ResourceSampleTransportCoverage")
    else:
        require(v["active"] is None and v["peak"] is None
                and (v["saturated"] is True or v["omitted_socket_observations"] > 0),
                "ResourceSampleTransportCoverage")


def validate_reply(value: Any, pid: int, *, profile: str | None = None) -> None:
    require(profile in (None, TRANSPORT_PROFILE), "ResourceSampleProfile")
    closed(value, {"status", "resources", "sdk"})
    require(value["status"] == "ok", "ResourceSampleStatus")
    r = closed(value["resources"], {"schema", "pid", "runtime", "monotonic_ms", "memory_bytes",
                                   "heap", "active_resources", "harness", "array_buffers_included_in_external"})
    require(r["schema"] == "cigar.node-resources.v1" and type(r["pid"]) is int
            and r["pid"] == pid, "ResourceSampleActorIdentity")
    require(type(r["runtime"]) is str and re.fullmatch(r"v\d+\.\d+\.\d+", r["runtime"]) is not None,
            "ResourceSampleRuntime")
    require(type(r["monotonic_ms"]) in (int, float) and math.isfinite(r["monotonic_ms"])
            and r["monotonic_ms"] >= 0, "ResourceSampleClock")
    for name, fields in (
        ("memory_bytes", {"rss", "heapTotal", "heapUsed", "external", "arrayBuffers"}),
        ("heap", {"used_heap_size", "total_heap_size", "total_physical_size", "malloced_memory"}),
        ("harness", {"tickets", "contexts", "rendered_bytes"}),
    ):
        for v in closed(r[name], fields).values():
            counter(v)
    require(r["array_buffers_included_in_external"] is True, "ResourceSampleExternalAccounting")
    counts = r["active_resources"]
    require(type(counts) is dict and len(counts) <= 128, "ResourceSampleActiveBound")
    for key, count in counts.items():
        require(type(key) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", key) is not None,
                "ResourceSampleActiveName")
        counter(count)
    sdk = closed(value["sdk"], {"schema", "status", "pending", "max_pending", "cleanup_failures", "transport_ownership"})
    if profile is None:
        require(sdk["schema"] == "cigar.sdk-resource-diagnostic.v1", "ResourceSampleSdkSchema")
        ownership = closed(sdk["transport_ownership"], {"status", "sockets", "listeners", "timers"})
        require(ownership == {"status": "unobserved", "sockets": None, "listeners": None, "timers": None},
                "ResourceSampleNoInventedOwnership")
    else:
        require(sdk["schema"] == "cigar.sdk-resource-diagnostic.v2" and sdk["status"] == "observed",
                "ResourceSampleSdkTransportRequired")
        validate_transport(sdk["transport_ownership"])
    if sdk["status"] == "unavailable":
        require(all(sdk[key] is None for key in ("pending", "max_pending", "cleanup_failures")),
                "ResourceSampleMissingCounters")
    else:
        require(sdk["status"] == "observed", "ResourceSampleSdkStatus")
        for key in ("pending", "max_pending", "cleanup_failures"):
            counter(sdk[key])
        require(0 <= sdk["pending"] <= sdk["max_pending"] and sdk["max_pending"] >= 1,
                "ResourceSamplePendingBound")


class ResourceCollector:
    """One shared original deadline for all six existing Node actor replies."""

    def __init__(self, journal: Any, clock: Any = time.monotonic, *, profile: str | None = None) -> None:
        require(profile in (None, TRANSPORT_PROFILE), "ResourceSampleProfile")
        self.profile = profile
        self.journal, self.clock = journal, clock
        self.count = 0

    def collect(self, actors: list[Any], *, elapsed: float) -> None:
        selected = [(i, actor) for i, actor in enumerate(actors) if actor.hello["runtime"] == "node"]
        begin = self.clock()
        end = begin + 5
        rows: list[dict[str, Any]] = []
        failure: str | None = None
        rejected = False
        try:
            require(len(actors) == 12 and [i for i, _ in selected] == [1, 3, 5, 7, 9, 11],
                    "ResourceSampleOriginalMixedRoster")
            require(type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= 0,
                    "ResourceSampleClock")
            for _, actor in selected:
                require(self.clock() < end and actor.process.poll() is None, "ResourceSampleOriginalEnd")
                actor.send({"op": "resources_diagnostic"})
            for i, actor in selected:
                remaining = end - self.clock()
                require(remaining > 0, "ResourceSampleOriginalEnd")
                # This owned harness queue receives only the requested diagnostic
                # frame. Preserve failures before checking schema/identity.
                value = actor.replies.get(timeout=remaining)
                encoded = None
                try:
                    encoded = json.dumps(value, allow_nan=False, separators=(",", ":")).encode()
                    require(len(encoded) <= MAX_SAMPLE_BYTES, "ResourceSampleFrameBound")
                    validate_reply(value, actor.process.pid, profile=self.profile)
                except Exception as error:
                    # Retain the binding and classified failure, not unvalidated
                    # text or fields that could contain private application data.
                    rows.append({"agent": i, "pid": actor.process.pid,
                        "invalid_reply_bytes": None if encoded is None else len(encoded),
                        "invalid_reply_sha256": None if encoded is None else hashlib.sha256(encoded).hexdigest(),
                        "failure_class": type(error).__name__})
                    rejected = True
                else:
                    rows.append({"agent": i, "pid": actor.process.pid, "reply": value})
            require(self.clock() <= end, "ResourceSampleOriginalEnd")
            require(not rejected, "ResourceSampleRejected")
        except Exception as error:
            failure = type(error).__name__
            raise
        finally:
            self.journal.append({"schema": "cigar.mixed-memory-resource-observation.v1", "kind": "resources",
                "elapsed_seconds": elapsed, "sample": self.count, "original_start_monotonic": begin,
                "original_end_monotonic": end, "finished_monotonic": self.clock(),
                "actors": rows, "failure_class": failure, "release_qualified": False})
            self.count += 1


def replay(path: Any, configuration: dict[str, Any], actor_pids: list[int]) -> dict[str, Any]:
    """Independently check every diagnostic frame; no plateau inference."""
    require(configuration["purpose"] == "diagnostic" and len(actor_pids) == len(set(actor_pids)) == 12
            and all(type(pid) is int and pid > 0 for pid in actor_pids),
            "ResourceSamplesDiagnosticOnly")
    interval = configuration["resource_sample_seconds"]
    require(type(interval) is int and 1 <= interval <= 300, "ResourceSampleInterval")
    previous = None
    maximum_gap = 0.0
    count = 0
    digest = hashlib.sha256()
    total_bytes = 0
    unavailable: set[int] = set()
    with path.open("rb") as stream:
        while raw := stream.readline(6 * MAX_SAMPLE_BYTES + 4097):
            total_bytes += len(raw)
            require(raw.endswith(b"\n") and len(raw) <= 6 * MAX_SAMPLE_BYTES + 4096
                    and total_bytes <= configuration["max_observation_bytes"], "ResourceSampleJournalBound")
            digest.update(raw)
            value = closed(json.loads(raw, object_pairs_hook=unique_fields), {
                "schema", "kind", "sequence", "elapsed_seconds", "sample", "original_start_monotonic",
                "original_end_monotonic", "finished_monotonic", "actors", "failure_class", "release_qualified"})
            require(value["schema"] == "cigar.mixed-memory-resource-observation.v1" and value["kind"] == "resources"
                    and type(value["sequence"]) is int and type(value["sample"]) is int
                    and value["sequence"] == value["sample"] == count and value["failure_class"] is None
                    and value["release_qualified"] is False, "ResourceSampleJournalSequence")
            elapsed = value["elapsed_seconds"]
            require(type(elapsed) in (int, float) and math.isfinite(elapsed)
                    and 0 <= elapsed <= configuration["seconds"] + configuration["max_unexplained_gap_seconds"],
                    "ResourceSampleJournalClock")
            if previous is not None:
                gap = elapsed - previous
                require(0 <= gap <= interval + configuration["max_maintenance_seconds"]
                        + configuration["max_unexplained_gap_seconds"], "ResourceSampleJournalGap")
                maximum_gap = max(maximum_gap, gap)
            else:
                require(elapsed <= configuration["max_unexplained_gap_seconds"], "ResourceSampleInitialMissing")
            previous = elapsed
            start, end, finished = (value[k] for k in
                ("original_start_monotonic", "original_end_monotonic", "finished_monotonic"))
            require(all(type(v) in (int, float) and math.isfinite(v) for v in (start, end, finished))
                    and start >= 0 and end == start + 5 and start <= finished <= end, "ResourceSampleOriginalEnd")
            require(type(value["actors"]) is list and len(value["actors"]) == 6,
                    "ResourceSampleOriginalMixedRoster")
            for row in value["actors"]:
                closed(row, {"agent", "pid", "reply"})
                require(type(row["agent"]) is int and type(row["pid"]) is int, "ResourceSampleActorIdentity")
            require([r["agent"] for r in value["actors"]] == [1, 3, 5, 7, 9, 11], "ResourceSampleOriginalMixedRoster")
            for row in value["actors"]:
                require(row["pid"] == actor_pids[row["agent"]], "ResourceSampleActorIdentity")
                validate_reply(row["reply"], row["pid"], profile=configuration.get("resource_diagnostic_profile"))
                if row["reply"]["sdk"]["status"] == "unavailable":
                    unavailable.add(row["agent"])
            count += 1
    require(count > 0 and previous is not None, "ResourceSamplesMissing")
    require(configuration["seconds"] - previous <= interval + configuration["max_maintenance_seconds"]
            + configuration["max_unexplained_gap_seconds"], "ResourceSampleFinalMissing")
    return {"schema": "cigar.mixed-memory-resource-replay.v1", "sha256": digest.hexdigest(),
            "samples": count, "node_actors": 6, "maximum_gap_seconds": maximum_gap,
            "sdk_counters_unavailable_agents": sorted(unavailable), "transport_ownership": (
                "individual_client_registered_resources" if configuration.get("resource_diagnostic_profile")
                == TRANSPORT_PROFILE else "unobserved"),
            "diagnostic_frames_verified": True, "release_qualified": False}


class ResourceDiagnosticSoak(Soak):
    def __init__(self, directory: Any, plan: Any, journal: Any, resource_journal: Any) -> None:
        super().__init__(directory, plan, journal)
        require(self.config["purpose"] == "diagnostic", "ResourceSamplesDiagnosticOnly")
        self.resources = ResourceCollector(resource_journal, profile=self.config.get("resource_diagnostic_profile"))
        self.next_resource_sample = 0.0

    def client_config(self, agent: int, connection: Any) -> Any:
        value = super().client_config(agent, connection)
        if self.config.get("resource_diagnostic_profile") == TRANSPORT_PROFILE and agent % 2 == 1:
            value["resource_diagnostic_profile"] = TRANSPORT_PROFILE
        return value

    def cycle(self) -> None:
        super().cycle()
        elapsed = time.monotonic() - self.started
        if elapsed >= self.next_resource_sample:
            self.resources.collect(self.actors, elapsed=elapsed)
            # Do not manufacture missed observations with an immediate burst.
            self.next_resource_sample = elapsed + self.config["resource_sample_seconds"]
