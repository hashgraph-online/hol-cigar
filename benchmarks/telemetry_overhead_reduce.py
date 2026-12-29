"""Independent numerical replay of the frozen telemetry-overhead operating point.

Standard library only. Numerical success never admits providers, lifecycle,
source custody, context semantics, native overlap, overhead or a release.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from statistics import median

_REDUCTION_ERRORS = (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError)
SCHEMA = "cigar.telemetry-overhead.raw.v1"
MODES = ("disabled", "healthy", "outage")
OPERATIONS = ("compile", "forget")
SLOTS = tuple("python" if slot % 2 == 0 else "node" for slot in range(12))
BLOCKS = 8
BOOTSTRAP_DRAWS = 10_000
MAX_INPUT_BYTES = 1024 * 1024  # Manifest only; raw actors are separately bounded.
MAX_ACTOR_BYTES = 16 * 1024 * 1024
SAFE_NUMBER = 9_007_199_254_740_991
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 16
MAX_CYCLES = 10_000
# Exact original broker_load.v1 numerical gates; no caller-controlled thresholds.
DURATION_MS = 3_000
FIXTURE_SHA256 = "95b84b654941d1debd4efcb4baf4419617458139f4b80d2acd97cbb149488d4d"


class InvalidInput(ValueError):
    """A fixed, non-echoing refusal (never include caller-controlled values)."""


def require(condition: bool) -> None:
    if not condition:
        raise InvalidInput("invalid telemetry overhead input")


def keys(value: object, expected: set[str]) -> None:
    require(type(value) is dict and set(value) == expected)


def decimal_bounds(value: Decimal) -> None:
    require(value.is_finite())
    parts = value.as_tuple()
    require(len(parts.digits) <= 32 and -400 <= parts.exponent <= 16)
    require(0 <= value <= SAFE_NUMBER)


def number(value: object, *, positive: bool = False) -> Fraction:
    require(type(value) in (int, float, Decimal))
    if type(value) is float:
        require(math.isfinite(value))
    if type(value) is Decimal:
        require(value.is_finite())
    if type(value) is int:
        require(0 <= value <= SAFE_NUMBER)
    else:
        decimal = value if type(value) is Decimal else Decimal(str(value))
        decimal_bounds(decimal)
    result = Fraction(str(value))
    require(result > 0 if positive else result >= 0)
    return result


def integer(value: object, lower: int, upper: int) -> int:
    require(type(value) is int and lower <= value <= upper)
    return value


def digest(value: object) -> None:
    require(type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value))


def treatment_order(seed: int) -> list[list[str]]:
    """Preregister before observation; byte-defined SHA256 ranking, not host RNG."""
    integer(seed, 0, 2**63 - 1)
    return [
        sorted(MODES, key=lambda mode, b=block: hashlib.sha256(f"order-v1:{seed}:{b}:{mode}".encode()).digest())
        for block in range(BLOCKS)
    ]


def block_draws(seed: int) -> list[tuple[int, ...]]:
    # Eight blocks: each low three bits is an exactly uniform block index.
    return [
        tuple(byte & 7 for byte in hashlib.sha256(f"bootstrap-v1:{seed}:{draw}".encode()).digest()[:BLOCKS])
        for draw in range(BOOTSTRAP_DRAWS)
    ]


def quantile(values: list, numerator: int, denominator: int):
    require(bool(values))
    return sorted(values)[max(0, (len(values) * numerator + denominator - 1) // denominator - 1)]


def absolute(values: list[Fraction]) -> dict | None:
    if not values:
        return None
    return {
        "count": len(values),
        "median_ms": float(median(values)),
        "p95_ms": float(quantile(values, 95, 100)),
        "p99_ms": float(quantile(values, 99, 100)),
        "max_ms": float(max(values)),
    }


def operation(value: object) -> tuple[bool, Fraction, object]:
    require(type(value) is dict and value.get("status") in ("ok", "error", "harness_error"))
    status = value["status"]
    fields = {"status", "elapsed_ms", "timing"}
    if status == "error":
        fields |= {"code", "dispatched"}
        require(type(value.get("code")) is str and 0 < len(value["code"]) <= 128)
        require(value.get("dispatched") is None or type(value["dispatched"]) is bool)
    if status == "harness_error":
        fields |= {"kind"}
        require(type(value.get("kind")) is str and 0 < len(value["kind"]) <= 128)
    keys(value, fields)
    elapsed = number(value["elapsed_ms"])
    timing = value["timing"]
    if timing is not None:
        keys(timing, {"queue_us", "service_us"})
        for item in timing.values():
            integer(item, 0, 9_007_199_254_740_991)
    return status == "ok", elapsed, timing


def actor(response: object, slot: int, expected_digest: str, start: Fraction) -> tuple[dict, dict, list[str]]:
    keys(
        response,
        {
            "slot",
            "runtime",
            "status",
            "kind",
            "samples",
            "actual_start_ms",
            "finish_ms",
            "monotonic_window_ms",
            "capped",
            "duration_ms",
            "native_timing",
            "attempted",
        },
    )
    require(type(response["slot"]) is int and response["slot"] == slot and response["runtime"] == SLOTS[slot])
    require(response["status"] == "ok" and response["kind"] == "measure")
    require(type(response["duration_ms"]) is int and response["duration_ms"] == DURATION_MS)
    require(type(response["capped"]) is bool)
    native = "validated-reply" if SLOTS[slot] == "python" else "unavailable"
    require(response["native_timing"] == native)
    began = number(response["actual_start_ms"], positive=True)
    finish = number(response["finish_ms"], positive=True)
    window = number(response["monotonic_window_ms"], positive=True)
    require(finish >= began)
    samples = response["samples"]
    require(type(samples) is list and 0 < len(samples) <= MAX_CYCLES)
    require(type(response["attempted"]) is int and response["attempted"] == len(samples))
    violations = []
    if response["capped"] or len(samples) == MAX_CYCLES or window < DURATION_MS:
        violations.append("incomplete-window")
    if abs(began - start) > 100:
        violations.append("start-skew")
    values = {op: [] for op in OPERATIONS}
    failures = []
    completed = 0
    failure_count = 0
    elapsed_total = Fraction(0)

    def failed(sequence, op, status):
        nonlocal failure_count
        failure_count += 1
        if len(failures) < 16:
            failures.append({"sequence": sequence, "operation": op, "status": status})

    context_mismatches = 0
    for sequence, sample in enumerate(samples):
        keys(sample, {"sequence", "lane", "compile", "forget", "rendered_sha256"})
        require(type(sample["sequence"]) is int and sample["sequence"] == sequence)
        require(type(sample["lane"]) is int and sample["lane"] == 0)
        good, elapsed, timing = operation(sample["compile"])
        elapsed_total += elapsed
        if native == "unavailable":
            require(timing is None)
        forgotten = False
        if good:
            require(timing is not None if native == "validated-reply" else timing is None)
            digest(sample["rendered_sha256"])
            context_mismatches += sample["rendered_sha256"] != expected_digest
            values["compile"].append(elapsed)
            if sample["forget"] is not None:
                forgotten, elapsed, forget_timing = operation(sample["forget"])
                elapsed_total += elapsed
                if native == "unavailable":
                    require(forget_timing is None)
                elif forgotten:
                    require(forget_timing is not None)
                if forgotten:
                    values["forget"].append(elapsed)
                else:
                    failed(sequence, "forget", sample["forget"]["status"])
            else:
                failed(sequence, "forget", "missing")
        else:
            require(sample["forget"] is None and sample["rendered_sha256"] is None)
            failed(sequence, "compile", sample["compile"]["status"])
        completed += good and forgotten
    if elapsed_total > window:
        violations.append("single-flight-elapsed-exceeds-window")
    if failure_count:
        violations.append("unexpected-operation-error")
    if context_mismatches:
        violations.append("context-digest-parity")
    if completed * 1000 < 5 * DURATION_MS:
        violations.append("progress")
    if any(not values[op] for op in OPERATIONS):
        violations.append("empty-operation-denominator")
    if values["compile"] and (quantile(values["compile"], 95, 100) > 250 or quantile(values["compile"], 99, 100) > 900):
        violations.append("compile-latency")
    stats = {
        "slot": slot,
        "runtime": SLOTS[slot],
        "attempted": len(samples),
        "completed": completed,
        "cycles_per_second": completed / 3,
        "failure_count": failure_count,
        "failure_representatives": failures,
        "failure_rows_retention_required": True,
        "summed_operation_elapsed_ms": float(elapsed_total),
        "monotonic_window_ms": float(window),
        "single_flight_excess_ms": float(max(Fraction(0), elapsed_total - window)),
        "context_digest_mismatches": context_mismatches,
        "operations": {op: absolute(values[op]) for op in OPERATIONS},
        "violations": violations,
    }
    return stats, values, violations


def displayed_ratio(value: Fraction):
    try:
        result = float(value)
        return result if math.isfinite(result) else None
    except OverflowError:
        return None


def exact_ratio(value: Fraction) -> str:
    return f"{value.numerator}/{value.denominator}"


def paired_estimate(disabled: list[Fraction], enabled: list[Fraction], draws: list[tuple[int, ...]]) -> dict:
    require(len(disabled) == BLOCKS and len(enabled) == BLOCKS)
    require(all(value > 0 for value in disabled))
    base, treatment = median(disabled), median(enabled)
    estimate = treatment / base - 1
    resamples = [median([enabled[i] for i in row]) / median([disabled[i] for i in row]) - 1 for row in draws]
    lower, upper = quantile(resamples, 25, 1000), quantile(resamples, 975, 1000)
    return {
        "disabled_median_ms": float(base),
        "enabled_median_ms": float(treatment),
        "overhead": displayed_ratio(estimate),
        "overhead_exact": exact_ratio(estimate),
        "strictly_below_five_percent": treatment * 20 < base * 21,
        "paired_block_percentile_95": [displayed_ratio(lower), displayed_ratio(upper)],
        "paired_block_percentile_95_exact": [exact_ratio(lower), exact_ratio(upper)],
    }


def reduce_study(study: object, *, _load_actor=None) -> dict:
    keys(study, {"schema", "registration", "cells"})
    require(study["schema"] == (SCHEMA if _load_actor is None else "cigar.telemetry-overhead.manifest.v1"))
    registration = study["registration"]
    keys(registration, {"seed", "order", "slots", "expected_rendered_sha256", "fixture_sha256"})
    seed = integer(registration["seed"], 0, 2**63 - 1)
    require(registration["order"] == treatment_order(seed))
    require(registration["slots"] == list(SLOTS))
    require(registration["fixture_sha256"] == FIXTURE_SHA256)
    expected = registration["expected_rendered_sha256"]
    require(type(expected) is list and len(expected) == 12)
    for item in expected:
        digest(item)
    cells = study["cells"]
    require(type(cells) is list and len(cells) == BLOCKS * len(MODES))
    reports = []
    medians = {(mode, slot, op): [] for mode in MODES for slot in range(12) for op in OPERATIONS}
    index = 0
    all_good = True
    for block, order in enumerate(registration["order"]):
        for mode in order:
            cell = cells[index]
            index += 1
            keys(cell, {"block", "mode", "start_at_ms", "actors"})
            require(type(cell["block"]) is int and cell["block"] == block and cell["mode"] == mode)
            start = number(cell["start_at_ms"], positive=True)
            require(type(cell["actors"]) is list and len(cell["actors"]) == 12)
            actors = []
            starts = []
            violations = []
            for slot, response in enumerate(cell["actors"]):
                if _load_actor is not None:
                    response = _load_actor(response, block, mode, slot)
                stats, values, errors = actor(response, slot, expected[slot], start)
                starts.append(number(response["actual_start_ms"], positive=True))
                actors.append(stats)
                if errors:
                    violations.append({"slot": slot, "codes": errors})
                for op in OPERATIONS:
                    medians[mode, slot, op].append(median(values[op]) if values[op] else None)
            skew = max(starts) - min(starts)
            fairness = {}
            for runtime in ("python", "node"):
                counts = [row["completed"] for row in actors if row["runtime"] == runtime]
                ratio = Fraction(min(counts), max(counts)) if max(counts) else Fraction(0)
                jain = (
                    Fraction(sum(counts) ** 2, len(counts) * sum(n * n for n in counts)) if any(counts) else Fraction(0)
                )
                passed = ratio >= Fraction(4, 5) and jain >= Fraction(19, 20)
                fairness[runtime] = {"min_max_ratio": float(ratio), "jain": float(jain), "passed": passed}
            passed = not violations and skew <= 100 and all(row["passed"] for row in fairness.values())
            all_good &= passed
            reports.append(
                {
                    "block": block,
                    "mode": mode,
                    "actors": actors,
                    "fairness": fairness,
                    "start_skew_ms": float(skew),
                    "violations": violations,
                    "original_gates_passed": passed,
                }
            )
    draws = block_draws(seed)
    comparisons = []
    estimates = {}  # At most 48 exact-vector keys; no cross-slot pooling.
    for mode in ("healthy", "outage"):
        for slot in range(12):
            for op in OPERATIONS:
                base, treatment = medians["disabled", slot, op], medians[mode, slot, op]
                if any(value is None for value in base + treatment):
                    estimate = {
                        "available": False,
                        "reason": "empty-operation-denominator",
                        "strictly_below_five_percent": False,
                    }
                else:
                    # Zero denominators are malformed, not favorable or omitted trials.
                    require(all(value > 0 for value in base))
                    key = (tuple(base), tuple(treatment))
                    if key not in estimates:
                        estimates[key] = paired_estimate(base, treatment, draws)
                    estimate = {"available": True, **estimates[key]}
                comparisons.append({"mode": mode, "slot": slot, "runtime": SLOTS[slot], "operation": op, **estimate})
    return {
        "schema": "cigar.telemetry-overhead.numerical.v1",
        "cells": reports,
        "comparisons": comparisons,
        "bootstrap": {
            "draws": BOOTSTRAP_DRAWS,
            "unit": "complete-eight-block-indices-shared-across-all-comparisons",
            "seed": seed,
            "index_sha256": hashlib.sha256(bytes(i for row in draws for i in row)).hexdigest(),
        },
        "original_gates_satisfied": all_good,
        "numerical_criteria_satisfied": all_good and all(row["strictly_below_five_percent"] for row in comparisons),
        "independent_verification_required": [
            "preregistration-and-attempt-completeness",
            "source-and-artifact-provenance",
            "native-context-source-scope-token-semantics",
            "provider-use-and-privacy",
            "blocked-native-overlap",
            "queue-drops-and-resource-bounds",
            "lifecycle-and-owned-process-disposition",
            "host-admission",
        ],
        "provider_qualified": False,
        "lifecycle_qualified": False,
        "overhead_qualified": False,
        "release_qualified": False,
    }


def unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def reject_constant(_value: str) -> None:
    raise InvalidInput("invalid telemetry overhead input")


def depth(value: object, level: int = 0) -> None:
    require(level <= MAX_DEPTH)
    if type(value) is Decimal:
        decimal_bounds(value)
    elif type(value) is dict:
        for child in value.values():
            depth(child, level + 1)
    elif type(value) is list:
        require(len(value) <= MAX_CYCLES)
        for child in value:
            depth(child, level + 1)


def parse_integer(value: str) -> int:
    require(len(value.lstrip("-")) <= 19)
    return int(value)


def load_bytes(body: bytes, limit=None) -> object:
    require(len(body) <= (MAX_INPUT_BYTES if limit is None else limit))
    try:
        value = json.loads(
            body,
            parse_float=Decimal,
            parse_int=parse_integer,
            parse_constant=reject_constant,
            object_pairs_hook=unique_pairs,
        )
        depth(value)
        return value
    except (ValueError, TypeError, RecursionError, UnicodeError) as error:
        raise InvalidInput("invalid telemetry overhead input") from error


def file_identity(info: os.stat_result) -> tuple:
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_uid,
        info.st_mode,
        info.st_nlink,
    )


def read_file(path, limit, *, dir_fd=None):
    lexical_before = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    require(stat.S_ISREG(lexical_before.st_mode))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        before = os.fstat(fd)
        require(file_identity(lexical_before) == file_identity(before))
        require(stat.S_ISREG(before.st_mode) and before.st_size <= limit)
        chunks = []
        remaining = limit + 1
        while remaining:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        require(file_identity(before) == file_identity(os.fstat(fd)))
        require(file_identity(before) == file_identity(os.stat(path, dir_fd=dir_fd, follow_symlinks=False)))
        body = b"".join(chunks)
        require(len(body) == before.st_size and len(body) <= limit)
        return body
    finally:
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="bounded manifest; 288 raw actor files beside it")
    parser.add_argument("output", type=Path, help="new exclusive numerical report")
    args = parser.parse_args()
    directory = None
    try:
        # One directory FD confines all raw inputs to exact flat preregistered names.
        directory = os.open(args.input.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        body = read_file(args.input.name, MAX_INPUT_BYTES, dir_fd=directory)
        study = load_bytes(body)

        def raw_actor(reference, block, mode, slot):
            keys(reference, {"file", "bytes", "sha256"})
            require(reference["file"] == f"block-{block}-{mode}-slot-{slot:02d}.json")
            integer(reference["bytes"], 1, MAX_ACTOR_BYTES)
            digest(reference["sha256"])
            raw = read_file(reference["file"], MAX_ACTOR_BYTES, dir_fd=directory)
            require(len(raw) == reference["bytes"] and hashlib.sha256(raw).hexdigest() == reference["sha256"])
            return load_bytes(raw, MAX_ACTOR_BYTES)

        report = reduce_study(study, _load_actor=raw_actor)
        report["raw_manifest"] = {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        # All 288 complete actor bodies remain identified by the immutable manifest.
        output = (json.dumps(report, allow_nan=False, separators=(",", ":")) + "\n").encode()
        require(len(output) <= MAX_OUTPUT_BYTES)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            view = memoryview(output)
            while view:
                count = os.write(fd, view)
                require(count > 0)
                view = view[count:]
            os.fsync(fd)
        finally:
            os.close(fd)
        return 0 if report["numerical_criteria_satisfied"] else 1
    except _REDUCTION_ERRORS:
        print("telemetry overhead reduction refused", file=sys.stderr)
        return 2
    finally:
        if directory is not None:
            os.close(directory)


if __name__ == "__main__":
    raise SystemExit(main())
