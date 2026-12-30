"""Bounded, independent process-memory/cadence replay for CIGAR 0.15 studies.

This complements API/authority transcript replay; it cannot qualify those checks.
No SDK, native library, profiler, network access or forced collection is used.
"""

import argparse
import hashlib
import json
import math
import statistics
from collections import deque
from pathlib import Path

MIB = 1024**2
ROLES = ("host", "worker", *(f"python-{i}" for i in range(6)),
         *(f"node-{i}" for i in range(6)))
ARTIFACTS = ("worker", "python_archive", "node_archive", "python_executable",
             "node_executable", "producer", "reducer", "fixture")
PERIODS = {"mutation": 60, "proposal": 300, "revocation": 600, "renewal": 120}
DURATIONS = {"uninterrupted": 72 * 3600, "recovery": 24 * 3600, "windows-mixed": 24 * 3600}
WINDOWS = "x86_64-pc-windows-msvc"
MAX_ROW_BYTES = 64 * 1024
MAX_TRANSCRIPT_BYTES = 2 * 1024**3


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact(value, keys, message):
    require(type(value) is dict and set(value) == set(keys), message)


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def hexadecimal(value, length):
    return (type(value) is str and len(value) == length
            and all(c in "0123456789abcdef" for c in value))


def configuration(study, purpose, platform, source_commit, artifacts):
    """Fixed release limits; diagnostic results never become acceptance results."""
    plan = {
        "schema": "cigar.endurance-memory-plan.v1",
        "study": study,
        "purpose": purpose,
        "platform": platform,
        "source_commit": source_commit,
        "artifacts": artifacts,
    }
    validate_plan(plan)
    return plan


def validate_plan(plan):
    exact(plan, ("schema", "study", "purpose", "platform", "source_commit",
                 "artifacts"), "unexpected plan fields")
    require(plan["schema"] == "cigar.endurance-memory-plan.v1", "unsupported plan")
    require(plan["study"] in DURATIONS, "invalid study")
    require(plan["study"] != "windows-mixed" or plan["platform"] == WINDOWS,
            "Windows mixed study requires Windows x64")
    require(plan["purpose"] in ("diagnostic", "acceptance"), "invalid purpose")
    require(plan["platform"] in ("aarch64-apple-darwin", "x86_64-unknown-linux-gnu",
                                  "x86_64-pc-windows-msvc"), "unsupported profile")
    require(hexadecimal(plan["source_commit"], 40), "exact source commit required")
    exact(plan["artifacts"], ARTIFACTS, "missing artifact identities")
    require(all(hexadecimal(v, 64) for v in plan["artifacts"].values()),
            "invalid artifact SHA-256")


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON key")
        value[key] = item
    return value


def decode(payload):
    return json.loads(payload, object_pairs_hook=unique_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(
                          ValueError("nonfinite JSON number")))


def processes(value):
    exact(value, ROLES, "missing or unexpected process role")
    identities = {}
    for role, sample in value.items():
        exact(sample, ("pid", "birth_id", "rss_bytes"), "invalid process sample")
        require(type(sample["pid"]) is int and sample["pid"] > 0, "invalid PID")
        # Producer hashes the OS process-start identity to detect PID reuse.
        require(hexadecimal(sample["birth_id"], 64), "missing process birth identity")
        require(type(sample["rss_bytes"]) is int and sample["rss_bytes"] > 0,
                "invalid RSS")
        identities[role] = (sample["pid"], sample["birth_id"])
    require(len(set(identities.values())) == len(ROLES), "duplicate process identity")
    require(len({pid for pid, _ in identities.values()}) == len(ROLES),
            "duplicate live PID")
    require(sum(p["rss_bytes"] for p in value.values()) < 2 * 1024**3,
            "aggregate RSS reaches 2 GiB limit")
    return identities


class Memory:
    """Retain at most one hour plus the first/final two hours per process."""

    def __init__(self, duration):
        self.duration = duration
        self.bucket = None
        self.hour = {r: [] for r in ROLES}
        self.medians = {r: [] for r in ROLES}
        self.first = {r: [] for r in ROLES}
        self.last = {r: deque() for r in ROLES}

    def flush(self):
        if self.bucket is not None:
            for role in ROLES:
                require(self.hour[role], "missing hourly memory observations")
                self.medians[role].append((self.bucket, statistics.median(self.hour[role])))
                self.hour[role].clear()

    def add(self, elapsed, samples):
        if elapsed < 7200 or elapsed >= self.duration:
            return
        bucket = int((elapsed - 7200) // 3600)
        if bucket != self.bucket:
            require(bucket == (0 if self.bucket is None else self.bucket + 1),
                    "missing hourly memory window")
            self.flush()
            self.bucket = bucket
        for role in ROLES:
            rss = samples[role]["rss_bytes"]
            self.hour[role].append(rss)
            if elapsed < 14400:
                self.first[role].append(rss)
            if elapsed >= self.duration - 7200:
                self.last[role].append(rss)

    def finish(self):
        self.flush()
        expected = (self.duration - 7200) // 3600
        report = {}
        for role, medians in self.medians.items():
            require(len(medians) == expected and self.first[role] and self.last[role],
                    "incomplete memory observation windows")
            center = statistics.mean(x for x, _ in medians)
            average = statistics.mean(y for _, y in medians)
            slope = sum((x - center) * (y - average) for x, y in medians) / sum(
                (x - center)**2 for x, _ in medians)
            first = statistics.median(self.first[role])
            last = statistics.median(self.last[role])
            report[role] = {
                "hourly_median_rss_bytes": [y for _, y in medians],
                "slope_mib_per_hour": slope / MIB,
                "first_two_hour_median_rss_bytes": first,
                "last_two_hour_median_rss_bytes": last,
                "growth_bytes": last - first,
                "growth_limit_bytes": max(0.05 * first, 16 * MIB),
                "passed": slope <= 0.25 * MIB and last - first <= max(0.05 * first, 16 * MIB),
            }
        return report


def replay(plan, path):
    """Reject incomplete evidence; report valid gate failures without erasing them."""
    validate_plan(plan)
    require(plan["artifacts"]["reducer"] == hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "reducer differs from registered artifact")
    duration = DURATIONS[plan["study"]]
    periods = dict(PERIODS)
    if plan["study"] == "recovery":
        periods["restart"] = 3600
    counts = {key: 0 for key in periods}
    memory = Memory(duration)
    identities = initial = active = completed = None
    last_time = progress = last_sample = 0
    max_gap = peak = records = size = replacements = 0
    final = False
    digest = hashlib.sha256()
    isolation = False
    seen_workers = set()
    with Path(path).open("rb") as stream:
        while payload := stream.readline(MAX_ROW_BYTES + 1):
            size += len(payload)
            require(len(payload) <= MAX_ROW_BYTES and payload.endswith(b"\n")
                    and size <= MAX_TRANSCRIPT_BYTES, "unbounded or truncated observation")
            digest.update(payload)
            row = decode(payload)
            require(type(row) is dict, "invalid observation")
            kind = row.get("kind")
            common = ("sequence", "kind", "elapsed_seconds")
            extra = {
                "start": ("processes", "dedicated_host", "forced_gc"),
                "sample": ("processes",),
                "maintenance-start": ("phase", "number"),
                "maintenance-end": ("phase", "number", "processes"),
                "complete": (),
                "final-verification": (),
            }
            require(kind in extra, "unknown observation kind")
            exact(row, (*common, *extra[kind]), "unexpected observation fields")
            require(type(row["sequence"]) is int and row["sequence"] == records,
                    "missing or duplicate sequence")
            elapsed = row["elapsed_seconds"]
            require(number(elapsed) and last_time <= elapsed <= duration + 30,
                    "invalid monotonic observation time")
            require(not final, "observation after final verification")
            last_time = elapsed
            records += 1
            if records == 1:
                require(kind == "start" and elapsed == 0, "missing study start")
                require(type(row["dedicated_host"]) is bool and row["forced_gc"] is False,
                        "forced GC or invalid isolation declaration")
                isolation = row["dedicated_host"]
                initial = identities = processes(row["processes"])
                seen_workers.add(identities["worker"])
                peak = sum(p["rss_bytes"] for p in row["processes"].values())
                continue
            require(kind != "start", "duplicate start")
            if kind == "final-verification":
                require(completed is not None and elapsed - completed <= 30,
                        "invalid final verification")
                final = True
                continue
            require(completed is None, "observation after duration completion")
            if kind == "maintenance-end":
                require(active is not None and (row["phase"], row["number"]) == active[:2],
                        "unpaired maintenance")
                require(elapsed - active[2] <= 30, "maintenance exceeds 30 seconds")
                observed = processes(row["processes"])
                if active[0] == "restart":
                    require(observed["worker"] != identities["worker"], "missing worker replacement")
                    require(observed["worker"] not in seen_workers, "reused worker birth identity")
                    require(all(observed[r] == identities[r] for r in ROLES if r != "worker"),
                            "client or host replaced during recovery")
                    replacements += 1
                    seen_workers.add(observed["worker"])
                else:
                    require(observed == identities, "unplanned process replacement")
                identities = observed
                peak = max(peak, sum(p["rss_bytes"] for p in row["processes"].values()))
                active = None
                progress = last_sample = elapsed
                continue
            require(active is None, "observation inside unfinished maintenance")
            gap = elapsed - progress
            max_gap = max(max_gap, gap)
            require(gap <= 5, "unexplained observation gap exceeds 5 seconds")
            progress = elapsed
            if kind == "sample":
                require(elapsed > last_sample, "duplicate sample time")
                # A bounded cadence prevents attacker-controlled sample density
                # from turning median accumulation into unbounded retention.
                require(elapsed - last_sample >= 0.5, "sample cadence below 0.5 seconds")
                observed = processes(row["processes"])
                require(observed == identities, "unplanned process replacement")
                last_sample = elapsed
                memory.add(elapsed, row["processes"])
                peak = max(peak, sum(p["rss_bytes"] for p in row["processes"].values()))
            elif kind == "maintenance-start":
                phase = row["phase"]
                require(phase in periods and type(row["number"]) is int
                        and row["number"] == counts[phase] + 1, "invalid maintenance sequence")
                due = row["number"] * periods[phase]
                require(due <= elapsed <= due + 30 and due < duration,
                        "maintenance outside registered schedule")
                counts[phase] += 1
                active = (phase, row["number"], elapsed)
            elif kind == "complete":
                require(duration <= elapsed <= duration + 30, "incomplete study duration")
                completed = elapsed
    require(final and active is None, "incomplete study transcript")
    require(all(counts[k] == (duration - 1) // period for k, period in periods.items()),
            "missing maintenance phase")
    memory_report = memory.finish()
    uninterrupted = plan["study"] != "recovery"
    # A scheduled worker restart does not reset the host or any client.
    persistent_processes_passed = all(
        metrics["passed"] for role, metrics in memory_report.items()
        if uninterrupted or role != "worker"
    )
    return {
        "schema": "cigar.endurance-memory-result.v1",
        "scope": "process-memory-and-cadence-only",
        "plan_sha256": hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "observations_sha256": digest.hexdigest(),
        "observation_records": records,
        "observation_bytes": size,
        "elapsed_seconds": completed,
        "study": plan["study"],
        "purpose": plan["purpose"],
        "platform": plan["platform"],
        "initial_identities": initial,
        "final_identities": identities,
        "worker_replacements": replacements,
        "maintenance": counts,
        "maximum_unexplained_gap_seconds": max_gap,
        "peak_aggregate_rss_bytes": peak,
        "memory": memory_report,
        "persistent_processes_plateau_passed": persistent_processes_passed,
        "memory_plateau_passed": persistent_processes_passed if uninterrupted else None,
        "memory_plateau_applicable": uninterrupted,
        "worker_memory_spans_replacements": not uninterrupted,
        "memory_and_cadence_qualified": plan["purpose"] == "acceptance" and isolation
            and persistent_processes_passed and (uninterrupted or replacements == 23),
        "api_and_authority_replay_required": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--observations", required=True, type=Path)
    args = parser.parse_args()
    require(args.plan.stat().st_size <= MAX_ROW_BYTES, "oversized plan")
    result = replay(decode(args.plan.read_bytes()), args.observations)
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    if result["purpose"] == "acceptance" and not result["memory_and_cadence_qualified"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
