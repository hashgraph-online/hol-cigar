"""SDK-free clock/projection replay; raw clock consistency never qualifies a release."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

MAX_ROW = 4 * 1024**2
MAX_JOURNAL = 2 * 1024**3
RESOLUTION_NS = 1000
WINDOWS = "x86_64-pc-windows-msvc"
WINDOWS_ACTIVE = "QueryUnbiasedInterruptTimePrecise"
CONTINUOUS = {
    "aarch64-apple-darwin": "mach_continuous_time",
    "x86_64-unknown-linux-gnu": "CLOCK_BOOTTIME",
    WINDOWS: "QueryInterruptTimePrecise",
}
ROLES = ("host", "worker", *(f"python-{i}" for i in range(6)), *(f"node-{i}" for i in range(6)))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


class Timebase(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]


class ClockObserver:
    """Bracket a wall and suspend-aware clock with host monotonic readings."""

    def __init__(self) -> None:
        self.numer, self.denom = 1, 1
        self.lib: Any = None
        self.monotonic = time.monotonic_ns
        implementation = time.get_clock_info("monotonic").implementation
        if sys.platform == "darwin":
            self.lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            self.lib.mach_timebase_info.argtypes = [ctypes.POINTER(Timebase)]
            self.lib.mach_timebase_info.restype = ctypes.c_int
            self.lib.mach_continuous_time.argtypes = []
            self.lib.mach_continuous_time.restype = ctypes.c_uint64
            value = Timebase()
            require(
                self.lib.mach_timebase_info(ctypes.byref(value)) == 0 and value.numer > 0 and value.denom > 0,
                "continuous clock timebase unavailable",
            )
            self.numer, self.denom = value.numer, value.denom
            self.source = "mach_continuous_time"
        elif sys.platform == "win32":
            # QPC alone is not an independent witness of time spent asleep.
            self.lib = ctypes.WinDLL("kernel32", use_last_error=True)
            self.source, implementation = CONTINUOUS[WINDOWS], WINDOWS_ACTIVE
            self.numer = 100
            for name in (self.source, implementation):
                function = getattr(self.lib, name)
                function.argtypes = [ctypes.POINTER(ctypes.c_uint64)]
                function.restype = None
            self.monotonic = lambda: self.windows_ns(WINDOWS_ACTIVE)
        else:
            require(
                sys.platform == "linux" and hasattr(time, "CLOCK_BOOTTIME"), "suspend-aware clock profile unsupported"
            )
            self.source = "CLOCK_BOOTTIME"
        self.identity = {
            "schema": "cigar.host-clock.v2",
            "continuous_source": self.source,
            "timebase_numer": self.numer,
            "timebase_denom": self.denom,
            "monotonic_implementation": implementation,
        }

    def windows_ns(self, name: str) -> int:
        ticks = ctypes.c_uint64()
        getattr(self.lib, name)(ctypes.byref(ticks))
        return ticks.value * self.numer

    def sample(self) -> dict[str, int]:
        start = self.monotonic()
        wall = time.time_ns()
        if self.source == CONTINUOUS[WINDOWS]:
            continuous = self.windows_ns(self.source)
        elif self.lib is not None:
            continuous = int(self.lib.mach_continuous_time()) * self.numer // self.denom
        else:
            continuous = time.clock_gettime_ns(int(getattr(time, self.source)))
        end = self.monotonic()
        require(0 < start <= end and wall > 0 and continuous > 0, "invalid host clocks")
        return {"monotonic_ns": start, "monotonic_end_ns": end, "wall_time_ns": wall, "boot_time_ns": continuous}


def decode(raw: bytes) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(value: str) -> Any:
        raise ValueError("nonfinite JSON number: " + value)

    def finite(value: str) -> float:
        parsed = float(value)
        require(math.isfinite(parsed), "nonfinite JSON float")
        return parsed

    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant, parse_float=finite)
    require(isinstance(value, dict), "JSON object required")
    return cast(dict[str, Any], value)


def rows(path: Path, row_limit: int) -> Iterator[dict[str, Any]]:
    size = 0
    with path.open("rb") as stream:
        index = 0
        while raw := stream.readline(row_limit + 1):
            size += len(raw)
            require(
                len(raw) <= row_limit and raw.endswith(b"\n") and size <= MAX_JOURNAL, "unbounded or truncated journal"
            )
            value = decode(raw)
            require(
                type(value.get("sequence")) is int and value["sequence"] == index,
                "missing or duplicate journal sequence",
            )
            index += 1
            yield value


def digest(path: Path) -> str:
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_JOURNAL, "invalid journal file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def replay(directory: Path) -> dict[str, Any]:
    names = ("plan.json", "observations.jsonl", "process-observations.jsonl")
    require((directory / "plan.json").stat().st_size <= MAX_ROW, "oversized plan")
    before = {name: digest(directory / name) for name in names}
    plan = decode((directory / "plan.json").read_bytes())
    require(plan.get("schema") == "cigar.broker-endurance-plan.v1", "unsupported producer plan")
    clock_id = plan.get("host_clock", {})
    require(
        isinstance(clock_id, dict)
        and set(clock_id)
        == {"schema", "continuous_source", "timebase_numer", "timebase_denom", "monotonic_implementation"}
        and clock_id["schema"] == "cigar.host-clock.v2",
        "missing bracketed suspend-aware clock registration",
    )
    source = CONTINUOUS.get(plan.get("platform"))
    require(
        source is not None
        and clock_id["continuous_source"] == source
        and (plan["platform"] != WINDOWS or (
            clock_id["monotonic_implementation"] == WINDOWS_ACTIVE
            and (clock_id["timebase_numer"], clock_id["timebase_denom"]) == (100, 1)
        ))
        and all(type(clock_id[k]) is int and 0 < clock_id[k] <= 2**32 - 1 for k in ("timebase_numer", "timebase_denom"))
        and isinstance(clock_id["monotonic_implementation"], str)
        and 0 < len(clock_id["monotonic_implementation"]) <= 128,
        "invalid clock identity",
    )
    config = plan["configuration"]
    require(
        config["purpose"] in {"acceptance", "diagnostic"}
        and (config["study"] in {"uninterrupted", "recovery"}
             or (config["study"] == "windows-mixed" and plan["platform"] == WINDOWS))
        and type(config["seconds"]) is int
        and 60 <= config["seconds"] <= 259200
        and config["max_unexplained_gap_seconds"] == 5
        and config["max_maintenance_seconds"] == 30,
        "unsupported clock study limits",
    )
    full = 259200 if config["study"] == "uninterrupted" else 86400
    require(config["seconds"] <= full and (config["purpose"] != "acceptance" or config["seconds"] == full),
            "shortened acceptance")
    process = rows(directory / "process-observations.jsonl", 64 * 1024)
    continuous_range: tuple[int, int] | None = None
    origin_range: tuple[int, int] | None = None
    first_mono = last_mono = None
    last_elapsed = -1.0
    last_sample = 0.0
    count = projected = 0
    complete = final = False
    active: tuple[str, int, int] | None = None
    max_read_span = 0
    max_wall_shift = 0
    last_wall_offset = None
    wall_backwards = False
    last_wall = None
    actors: list[int] | None = None
    end_elapsed = None
    for row in rows(directory / "observations.jsonl", MAX_ROW):
        count += 1
        raw_elapsed = row.get("elapsed_seconds")
        if not isinstance(raw_elapsed, (int, float)) or isinstance(raw_elapsed, bool):
            raise ValueError("invalid reported elapsed clock")
        elapsed = float(raw_elapsed)
        require(
            type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= last_elapsed,
            "invalid reported elapsed clock",
        )
        last_elapsed = elapsed
        require(not final, "primary records after final verification")
        witness = row.get("host_clock")
        require(
            isinstance(witness, dict)
            and set(witness) == {"monotonic_ns", "monotonic_end_ns", "wall_time_ns", "boot_time_ns"}
            and all(type(v) is int and v > 0 for v in witness.values()),
            "invalid bracketed clock witness",
        )
        witness = cast(dict[str, int], witness)
        start, end, wall, boot = (
            witness[k] for k in ("monotonic_ns", "monotonic_end_ns", "wall_time_ns", "boot_time_ns")
        )
        require(start <= end and (last_mono is None or start >= last_mono), "host monotonic clock reversed")
        span = end - start
        max_read_span = max(max_read_span, span)
        require(span <= 5 * 10**9, "unexplained gap inside clock reading")
        # Integer conversion uncertainty is one microsecond; observed brackets,
        # rather than a percentage of run duration, bound sleep-clock comparison.
        interval = (boot - end - RESOLUTION_NS, boot - start + RESOLUTION_NS)
        continuous_range = (
            interval
            if continuous_range is None
            else (max(continuous_range[0], interval[0]), min(continuous_range[1], interval[1]))
        )
        require(
            continuous_range[0] <= continuous_range[1],
            "continuous/monotonic offset changed; suspension or inconsistent witness",
        )
        # Elapsed is sampled just before append. Its unsampled append delay is
        # bounded by the already registered five-second unexplained-gap limit.
        e_ns = round(elapsed * 10**9)
        origin = (start - e_ns - 5 * 10**9 - RESOLUTION_NS, end - e_ns + RESOLUTION_NS)
        origin_range = (
            origin if origin_range is None else (max(origin_range[0], origin[0]), min(origin_range[1], origin[1]))
        )
        require(origin_range[0] <= origin_range[1], "reported elapsed disagrees with host monotonic witnesses")
        wall_offset = wall - start
        if last_wall_offset is not None:
            max_wall_shift = max(max_wall_shift, abs(wall_offset - last_wall_offset))
            wall_backwards |= last_wall is not None and wall < last_wall
        last_wall_offset, last_wall = wall_offset, wall
        if first_mono is None:
            first_mono = start
        last_mono = end
        kind = row.get("kind")
        projection = None
        if count == 1:
            require(kind == "start" and elapsed == 0, "missing study start")
            raw_actors = row.get("actor_pids")
            require(
                isinstance(raw_actors, list)
                and len(raw_actors) == 12
                and len(set(raw_actors)) == 12
                and all(type(pid) is int and pid > 0 for pid in raw_actors),
                "invalid actor identity vector",
            )
            actors = cast(list[int], raw_actors)
            projection = "start"
        elif kind == "cycle":
            require(not complete and active is None, "cycle outside active study")
            if elapsed - last_sample >= 0.5:
                projection, last_sample = "sample", elapsed
        elif kind == "maintenance-start":
            require(
                not complete
                and active is None
                and isinstance(row.get("phase"), str)
                and type(row.get("number")) is int
                and row["number"] > 0,
                "invalid maintenance clock boundary",
            )
            active = (row["phase"], row["number"], start)
            projection = kind
        elif kind == "maintenance-end":
            if active is None:
                raise ValueError("unpaired maintenance clocks")
            require(
                active[:2] == (row.get("phase"), row.get("number")),
                "unpaired maintenance clocks",
            )
            require(
                start - active[2] <= 30 * 10**9 + max_read_span, "maintenance host clock exceeds registered duration"
            )
            active = None
            projection, last_sample = kind, elapsed
        elif kind == "duration-complete":
            require(active is None and not complete and elapsed >= config["seconds"], "incomplete study duration")
            require(
                start - first_mono >= config["seconds"] * 10**9 - 5 * 10**9,
                "host clocks do not witness registered duration",
            )
            complete, end_elapsed, projection = True, elapsed, "complete"
        elif kind == "final-verification":
            if end_elapsed is None:
                raise ValueError("invalid final verification clock")
            require(complete and elapsed - end_elapsed <= 30, "invalid final verification clock")
            final, projection = True, kind
        else:
            raise ValueError("failed or unsupported primary event")
        if projection is not None:
            paired = next(process, None)
            if paired is None:
                raise ValueError("primary/process journal projection mismatch")
            require(
                paired.get("kind") == projection and paired.get("elapsed_seconds") == elapsed,
                "primary/process journal projection mismatch",
            )
            if projection.startswith("maintenance-"):
                require(
                    (paired.get("phase"), paired.get("number")) == (row["phase"], row["number"]),
                    "maintenance projection mismatch",
                )
            if projection in {"start", "sample", "maintenance-end"}:
                values = paired.get("processes")
                require(isinstance(values, dict) and set(values) == set(ROLES), "missing projected process roles")
                values = cast(dict[str, Any], values)
                if projection in {"start", "sample"}:
                    if actors is None:
                        raise ValueError("missing initial actors")
                    require(values["worker"].get("pid") == row.get("worker_pid"), "worker PID differs across journals")
                    for index, pid in enumerate(actors):
                        role = ("node" if index % 2 else "python") + "-" + str(index // 2)
                        require(values[role].get("pid") == pid, "actor PID differs across journals")
            projected += 1
    require(final and active is None and next(process, None) is None, "incomplete or unmatched journal projection")
    require(before == {name: digest(directory / name) for name in names}, "clock replay input drift")
    return {
        "schema": "cigar.endurance-clock-evaluation.v1",
        "clock_consistency_passed": True,
        "primary_records": count,
        "projected_process_records": projected,
        "inputs_sha256": before,
        "continuous_monotonic_offset_interval_ns": continuous_range,
        "elapsed_origin_interval_ns": origin_range,
        "maximum_clock_read_span_ns": max_read_span,
        "maximum_adjacent_wall_offset_change_ns": max_wall_shift,
        "wall_clock_reversed": wall_backwards,
        "wall_clock_adjustment_review_pending": True,
        "clock_witness_authenticity_verified": False,
        "host_suspend_audit_qualified": False,
        "release_qualified": False,
        "scope": (
            "submitted clock consistency and exact primary/process event projection; "
            "no API, OS, host-isolation or external-clock attestation"
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result: dict[str, Any] = {
        "schema": "cigar.endurance-clock-evaluation.v1",
        "clock_consistency_passed": False,
        "host_suspend_audit_qualified": False,
        "release_qualified": False,
    }
    try:
        result = replay(args.directory)
    except Exception as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    raise SystemExit(0 if result["clock_consistency_passed"] else 1)


if __name__ == "__main__":
    main()
