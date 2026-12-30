"""Recompute installed telemetry evidence without loading the SDK or providers."""

import argparse
import json
import math
import sys
from itertools import pairwise
from pathlib import Path
from urllib.parse import unquote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import telemetry_overhead_reduce as numeric
from qualification_artifacts import DARWIN, MIB, digest, distribution, inventory_hash, read, require

# Includes all twelve independent rendering digests, the seed and the eight orders.
REGISTRATION_SHA256 = "8de9428a00594a8499b242df2ee6724dbff91cbe9bdb581ad4d7f8a8809a4395"
UNITS = {"operations": "{operation}", "duration": "ms", "pending": "{operation}",
         "service.duration": "us", "queue.duration": "us"}


def observed_path(name, mirror):
    """Reopen Darwin observations from a byte-preserving, enrolled copy on the reviewer host."""
    if mirror is None:
        return Path(name)
    require(type(name) is str and name.startswith("/") and "\\" not in name and ":" not in name,
            "noncanonical observation path")
    parts = name[1:].split("/")
    require(all(part not in ("", ".", "..") for part in parts), "noncanonical observation path")
    path = mirror.joinpath(*parts)
    require(path.is_relative_to(mirror) and path.resolve(strict=True) == path, "linked observation")
    return path


def verify_pin(pin, path, limit=512 * MIB, *, mirror=None):
    original = str(path) if mirror is None else "/" + path.relative_to(mirror).as_posix()
    require(pin == {"path": original, "sha256": digest(path, limit), "bytes": path.stat().st_size},
            "file binding differs")


def pinned(pin, path, limit=4 * MIB, *, mirror=None):
    verify_pin(pin, path, limit, mirror=mirror)
    return read(path, limit)


def counters(consumer):
    buffer = consumer["buffer"]
    counts = [consumer[k] for k in ("submitted", "recorded", "partial", "discarded", "unknown", "in_flight")]
    require(all(type(n) is int and n >= 0 for n in counts + [buffer[k] for k in ("observed", "queued", "dropped")]),
            "invalid counts")
    require(type(buffer["capacity"]) is int and buffer["capacity"] == 256
            and buffer["queued"] <= 256 and consumer["in_flight"] <= 64,
            "unbounded queue or batch")
    require(consumer["submitted"] == sum(counts[1:])
            and buffer["observed"] == consumer["submitted"] + buffer["queued"] + buffer["dropped"],
            "unaccounted events")


def metrics(aggregate, descriptor, cycles, ack):
    require(set(aggregate) == {"schema", "observed_ns", "clock", "resources", "request_ack", "metrics"}
            and aggregate["schema"] == "cigar.telemetry-overhead.aggregate.v1"
            and aggregate["resources"] == [descriptor] and aggregate["request_ack"] == ack, "resource drift")
    remaining = {(operation, "cigar.client." + metric): unit for operation in ("compile", "forget_ticket")
                 for metric, unit in UNITS.items()}
    for row in aggregate["metrics"]:
        attrs = row["attributes"]
        op = attrs["cigar.operation"]
        require(attrs == {"cigar.operation": op, "cigar.dispatch": "completed", "cigar.outcome": "success"}
                and remaining.pop((op, row["name"]), None) == row["unit"] and isinstance(row["unit"], str),
                "unexpected metric or attribute")
        fields = {"name", "attributes", "unit"}
        if row["name"] == "cigar.client.operations":
            require(set(row) == fields | {"value"} and type(row["value"]) is int and row["value"] == cycles,
                    "incorrect operation count")
            continue
        stats = {"count", "min", "max", "sum"}
        if descriptor["sdk_language"] == "node":
            values = row["value"]
            require(set(row) == fields | {"value"} and set(values) == stats | {"buckets"}, "unexpected histogram")
            buckets = values["buckets"]
            bounds, counts = buckets["boundaries"], buckets["counts"]
            require(set(buckets) == {"boundaries", "counts"} and len(bounds) + 1 == len(counts)
                    and all(type(x) is int and x >= 0 for x in counts) and sum(counts) == cycles
                    and all(type(v) in (float, int) and math.isfinite(v) and v >= 0 for v in bounds)
                    and all(a < b for a, b in pairwise(bounds)), "bad histogram buckets")
        else:
            require(set(row) == fields | stats, "unexpected histogram")
            values = row
        require(values["count"] == cycles and all(type(values[k]) in (float, int) and math.isfinite(values[k])
                and values[k] >= 0 for k in stats)
                and values["min"] * cycles <= values["sum"] <= values["max"] * cycles, "bad histogram")
    require(not remaining, "missing provider metrics")


def origins(values, root, pins):
    require(bool(values), "no module origins")
    for value in (values.values() if isinstance(values, dict) else values):
        path = Path(unquote(urlparse(value).path)) if value.startswith("file:") else Path(value)
        require(path.is_relative_to(root) and str(path) in pins, "unregistered imported module")


def blocked_calls(measured, intervals):
    lower, upper = int(measured["observed_block_receipt_ns"]), int(measured["still_in_flight_ns"])
    last = int(measured["last_no_flight_ns"])
    bounds = [int(v) for v in measured["watchdog_deadline_bounds_ns"]]
    require(int(measured["gate_arm_ns"]) <= int(intervals[0]["begin_ns"]) and last <= lower < upper
            and bounds == [last + 5_000_000_000, lower + 5_000_000_000]
            and upper < lower + 5_000_000_000, "watchdog or gate mismatch")
    count = sum(call["status"] == "ok" and lower <= int(call["begin_ns"]) < int(call["end_ns"]) <= upper
                for call in intervals)
    require(count > 0, "no successful whole native call during outage")
    return count


def actor_evidence(folder, mode, slot, count, acquired, receipt_pins, plan, pins, members, *, mirror=None):
    runtime = numeric.SLOTS[slot]
    directory = folder / f"slot-{slot:02d}"
    measured = pinned(receipt_pins[slot], directory / "measurement-receipt.json", mirror=mirror)
    final = pinned(receipt_pins[slot + 12], directory / "actor-receipt.json", mirror=mirror)
    require(final["measurement_pin"] == receipt_pins[slot] and final["slot"] == slot and final["mode"] == mode
            and final["actor"]["pid"] == acquired["pid"] and final["cleanup_complete"] is True
            and final["treatment_contract_satisfied"] is True, "actor join failed")
    require(all(final[key] == value for key, value in measured.items()
                if key not in ("intervals", "snapshots", "cleanup_complete")), "measurement changed")
    origins(final["sdk_origins"], plan[runtime]["sdk_root"], pins)
    if runtime == "python":
        require(final["actor"]["birth"] == acquired["birth"] and final["actor"]["group"] == acquired["group"]
                and final["optional_provider_loaded_in_actor"] is False, "wrong Python actor or provider import")
        # A macOS framework launcher can exec Python.app. Check both pins independently.
        executable = final["actor"]["executable"]
        verify_pin(executable, observed_path(executable["path"], mirror), mirror=mirror)
    intervals = measured["intervals"]
    require(len(intervals) == 2 * count, "missing intervals")
    end = 0
    for index, row in enumerate(intervals):
        require(row["status"] == "ok" and row["sequence"] == index // 2
                and row["operation"] == ("compile", "forget")[index % 2]
                and end <= int(row["begin_ns"]) < int(row["end_ns"]) < 2**64, "bad operation interval")
        end = int(row["end_ns"])
    snapshots = final["snapshots"]
    require(set(snapshots) == {"pre_timed", "post_timed", "settled", "closed"}
            and measured["snapshots"] == {k: snapshots[k] for k in ("pre_timed", "post_timed")}, "snapshot mismatch")
    pre, post_time, settled_time, closed_time = (
        int(snapshots[k]["observed_ns"]) for k in ("pre_timed", "post_timed", "settled", "closed")
    )
    begin, ready = int(final["startup_begin_ns"]), int(final["startup_end_ns"])
    require(0 < begin <= ready <= pre <= int(intervals[0]["begin_ns"]) < end
            <= post_time <= settled_time <= closed_time, "inconsistent startup, call or disposal window")
    descriptor = {"sdk_language": runtime, "sdk_version": "0.15.0", "runtime_version": plan[runtime]["runtime_version"]}
    for snap in snapshots.values():
        hook = snap["client_hook"]
        require(hook["enabled"] is (mode != "disabled") and not hook["hook_circuit_open"]
                and hook["unconfirmed_captures"] == hook["suppressed"] == 0
                and snap["client_lifecycle"]["pending"] == snap["client_lifecycle"]["cleanup_failures"] == 0,
                "capture or client failure")
        if snap.get("capture") is not None:
            require(snap["capture"]["capture_failures"] == 0 and snap["capture"]["circuit_open"] is False,
                    "telemetry capture failure")
        if mode == "disabled":
            require(snap["consumer"] is None, "consumer in control")
        else:
            require(snap["consumer"]["resource"] == descriptor, "wrong resource")
            counters(snap["consumer"])
    stats = {"slot": slot, "runtime": runtime, "cycles": count, "calls_while_blocked": 0,
             "startup_ns": ready - begin}
    if mode == "disabled":
        require("provider" not in final and not final["blocked"] and not final["overlap"], "invalid disabled control")
        return stats
    provider = read(directory / "provider-ready.json")
    require(provider == final["provider"] and provider["resource"] == descriptor
            and provider["network_exporter"] is False and provider["aggregate_history"] == "latest-only"
            and provider["provider_version"] == ("1.45.2" if runtime == "python" else "2.11.0"), "provider differs")
    if runtime == "python":
        origins(provider["origins"], plan[runtime]["provider_root"], pins)
        exporter = final["exporter_acquisition"]
        require(exporter["pid"] == provider["actor"]["pid"] == final["exporter_original_pid"]
                and exporter["birth"] == provider["actor"]["birth"] and exporter["pid"] not in members
                and final["exporter_terminal_returncode"] in (0, -15, -9), "wrong exporter")
        members[exporter["pid"]] = exporter["birth"]
    else:
        origins(provider["origins"], Path(plan[runtime]["provider_package"]).parent, pins)
        require(provider["actor"]["pid"] == acquired["pid"] and provider["actor"]["thread_id"] > 0,
                "wrong worker thread")
    before, post, settled, closed = (snapshots[k]["consumer"] for k in ("pre_timed", "post_timed", "settled", "closed"))
    events = (count + 2) * 2
    require(before["state"] == "ready" and before["recorded"] == before["buffer"]["observed"] == 4
            and before["in_flight"] == before["buffer"]["queued"] == 0
            and closed["cleanup_complete"] and closed["in_flight"] == 0
            and closed["buffer"]["observed"] == events, "bad warmup or terminal state")
    metrics(final["warmup_aggregate"], descriptor, 2, "warmup")
    if mode == "healthy":
        require(settled["state"] == "ready" and closed["recorded"] == events
                and final["blocked"] is None and final["overlap"] is False, "healthy delivery failed")
        metrics(final["final_aggregate"], descriptor, count + 2, "final")
    else:
        block = read(directory / "blocked.json")
        require(block == final["blocked"] and block["actor"]["pid"] == provider["actor"]["pid"]
                and block["actor"]["birth"] == provider["actor"]["birth"]
                and block["actor"].get("thread_id") == provider["actor"].get("thread_id")
                and (directory / "blocked.ready").is_file() and final["overlap"] is True
                and pre <= int(final["gate_arm_ns"]) <= int(block["callback_entered_ns"])
                <= int(final["observed_block_receipt_ns"]) < int(final["still_in_flight_ns"]) <= post_time
                and settled_time >= int(final["watchdog_deadline_bounds_ns"][0])
                and post["state"] == "ready" and post["in_flight"] == closed["unknown"] > 0
                and closed["partial"] == closed["discarded"] == 0
                and settled["state"] == closed["state"] == "failed"
                and closed["reason"] == settled["reason"] == "timeout" and closed["recorded"] == 4,
                "missing blocked callback or watchdog")
        stats["calls_while_blocked"] = blocked_calls(measured, intervals)
    stats.update(queued=closed["buffer"]["queued"], dropped=closed["buffer"]["dropped"],
                 unknown=closed["unknown"], recorded=closed["recorded"],
                 peak_sampled_queue=max(v["consumer"]["buffer"]["queued"] for v in snapshots.values()))
    return stats


def review_cell(root, record, controller, index, plan, pins, seen, *, mirror=None):
    block, mode = record["block"], record["mode"]
    folder = root / f"block-{block}-{mode}"
    owner = pinned(controller["owners"][index], root / f"owner-{block}-{mode}.json", mirror=mirror)
    cell = pinned(controller["cell_pins"][index], folder / "cell-result.json", mirror=mirror)
    require(cell["block"] == block and cell["mode"] == mode and cell["start_at_ms"] == record["start_at_ms"]
            and cell["passed"] and cell["first_failure"] is None and not cell["cleanup_errors"]
            and len(cell["raw"]) == len(record["actors"]) == len(cell["terminals"]) == 12
            and len(cell["receipts"]) == 24, "incomplete cell")
    start, end = int(owner["original_started_ns"]), int(owner["work_end_ns"])
    require(owner["passed"] and owner["returncode"] == 0 and owner["streams_closed"]
            and not owner["cleanup_errors"] and owner["retained_owners"] == 0 and owner["first_failure_end_ns"] is None
            and not owner["group_dispositions"][-1]["rows"] and not owner["group_dispositions"][-1]["running"]
            and start == int(cell["original_start_ns"]) and end == int(cell["original_end_ns"])
            and 0 < end - start <= 60_000_000_000 and start < int(owner["actual_terminal_ns"]) <= end,
            "owner not clean or deadline exceeded")
    native, stopped = cell["native"], cell["native_terminal"]
    require(native["group"] == owner["group"] == native["session"]
            and native["executable"]["sha256"] == plan["worker_sha256"] and stopped["validated"]
            and stopped["pid"] == native["pid"] and stopped["close_returned"] and stopped["returncode"] == 0
            and stopped["sdk_cleanup_complete"] and not stopped["io_thread_alive"] and not stopped["observation_errors"]
            and stopped["stdio_closed"] == {"stdin": True, "stdout": True, "stderr": None}
            and all(stopped["preclose"][k] == native[k] for k in ("pid", "birth", "group", "executable")),
            "worker identity or terminal differs")
    members = {native["pid"]: native["birth"]}
    acquired = [a for a in cell["acquired"] if "slot" in a]
    require([a["slot"] for a in acquired] == list(range(12)), "missing actor")
    actors, starts = [], []
    for slot, claim in enumerate(acquired):
        actor, terminal = claim["actor"], cell["terminals"][slot]
        pid = actor["pid"]
        expected = plan["python"]["canonical_target"] if numeric.SLOTS[slot] == "python" else plan["node"]["executable"]
        require(pid not in members and actor["group"] == native["group"] and terminal["pid"] == pid
                and actor["birth"] == terminal["birth"] and terminal["returncode"] == 0 and terminal["streams_closed"]
                and terminal["reader_joined"] and pins[expected] == actor["executable"],
                "actor identity or terminal differs")
        members[pid] = actor["birth"]
        ref = record["actors"][slot]
        path = root / f"block-{block}-{mode}-slot-{slot:02d}.json"
        raw_pin = cell["raw"][slot]
        verify_pin(raw_pin, path, 16 * MIB, mirror=mirror)
        require(ref == {"file": path.name, "bytes": raw_pin["bytes"], "sha256": raw_pin["sha256"]}, "raw pin drift")
        raw = numeric.load_bytes(path.read_bytes(), 16 * MIB)
        stats, _, errors = numeric.actor(raw, slot, plan["registration"]["expected_rendered_sha256"][slot],
                                         numeric.number(record["start_at_ms"], positive=True))
        require(not errors and stats["completed"] == len(raw["samples"]), "actor did not meet original gates")
        starts.append(numeric.number(raw["actual_start_ms"]))
        actors.append(actor_evidence(folder, mode, slot, stats["completed"], actor,
                                    cell["receipts"], plan, pins, members, mirror=mirror))
    require(max(starts) - min(starts) <= 100, "start skew")
    for parity in (0, 1):
        counts = [actor["cycles"] for actor in actors[parity::2]]
        require(5 * min(counts) >= 4 * max(counts) and 20 * sum(counts)**2 >= 19 * 6 * sum(n*n for n in counts),
                "per-language fairness")
    samples = [s for s in cell["process_samples"] if s["phase"] == "timed-window"]
    require(samples and cell["timed_resource_samples_complete"] and cell["resource_samples"], "missing timed resources")
    require(len(members) == (13 if mode == "disabled" else 19), "wrong actor or exporter count")
    for entry in cell["acquired"]:
        if "discovered_group_member" not in entry:
            continue
        extra = entry["discovered_group_member"]
        pid = extra["pid"]
        require(extra["group"] == extra["session"] == native["group"], "helper outside owned session")
        executable = extra["executable"]
        verify_pin(executable, observed_path(executable["path"], mirror), mirror=mirror)
        if pid in members:
            require(extra["birth"] == members[pid], "helper birth changed")
        else:
            require(extra["argv"][-1].startswith("from multiprocessing.resource_tracker import main"),
                    "unrecognized group member")
            members[pid] = extra["birth"]
    for resource in cell["resource_samples"]:
        require(0 <= resource["study_bytes"] <= 8 * 1024**3 and 0 <= resource["temporary_bytes"] <= 4 * 1024**3
                and 0 < resource["entries"] <= 20_000, "resource limits exceeded")
    peak = 0
    for sample in samples:
        require(sample["resource_sample_complete"] and not sample["missing_known_pids"]
                and not sample["unknown_or_changed_birth_pids"], "incomplete measurement resources")
        rows = {v["pid"]: v for v in sample["rows"] if v["role"] != "reaped-sampler-helper"}
        host = rows[owner["pid"]]
        members.setdefault(owner["pid"], host["birth_before"])
        require(set(rows) == set(members), "unattributed process or incomplete timed sample")
        for pid, birth in members.items():
            item = rows[pid]
            require(birth and item["birth_before"] == item["birth_after"] == birth and item["rss_kib"] > 0,
                    "unobserved process or changed birth")
        peak = max(peak, sum(item["rss_kib"] for item in rows.values()))
    for key in members.items():
        require(key not in seen, "reused process cohort")
        seen.add(key)
    return {"block": block, "mode": mode, "actors": actors, "cycles": sum(r["cycles"] for r in actors),
            "peak_group_rss_kib": peak, "processes": len(members),
            "start_ns": start, "terminal_ns": int(owner["actual_terminal_ns"])}


def study_numerics(root, manifest):
    def load(reference, block, mode, slot):
        path = root / f"block-{block}-{mode}-slot-{slot:02d}.json"
        require(reference["file"] == path.name and digest(path, 16 * MIB) == reference["sha256"]
                and path.stat().st_size == reference["bytes"], "raw study changed")
        return numeric.load_bytes(path.read_bytes(), 16 * MIB)

    return numeric.reduce_study(manifest, _load_actor=load)


def review(args, *, mirror=None):
    plan_path = args.plan
    plan = read(plan_path)
    require(digest(plan_path) == args.plan_sha256 and plan["schema"] == "cigar.telemetry-overhead.execution.v1"
            and inventory_hash(plan["registration"]) == REGISTRATION_SHA256, "unregistered plan or order")
    catalog = pinned(plan["catalog_pin"], observed_path(plan["catalog_pin"]["path"], mirror), mirror=mirror)
    verify_pin(catalog["candidate"], args.candidate, mirror=mirror)
    require(catalog["source_commit"] == args.commit and catalog["pins"] == plan["inputs"]
            and catalog["archives"] == plan["archives"] and catalog["workers"] == plan["workers"]
            and all(catalog[lang] == plan[lang] for lang in ("python", "node")), "catalog differs")
    pins = {}
    for pin in plan["inputs"] + plan["source_pins"] + [plan["fixture"]]:
        verify_pin(pin, observed_path(pin["path"], mirror), mirror=mirror)
        pins[pin["path"]] = pin
    require(plan["fixture"]["sha256"] == numeric.FIXTURE_SHA256 and digest(Path(numeric.__file__)) ==
            pins[str(Path(plan["source"]) / "telemetry_overhead_reduce.py")]["sha256"], "reducer or fixture changed")
    bindings, inventories = distribution(args.candidate, args.candidate_sha256, args.commit, DARWIN,
        {lang: observed_path(archive["path"], mirror)
         for lang, archive in zip(("python", "node"), plan["archives"], strict=True)},
        {lang: observed_path(plan[lang]["sdk_root"], mirror) for lang in ("python", "node")})
    require(bindings["worker_sha256"] == plan["worker_sha256"]
            and all(pin["sha256"] == plan["worker_sha256"] for pin in plan["workers"]), "different worker")
    for lang, members in inventories.items():
        for name, checksum in members.items():
            require(pins[str(Path(plan[lang]["sdk_root"]) / name)]["sha256"] == checksum, "unpinned SDK member")
    mode = args.kind
    root = observed_path(plan[mode + "_root"], mirror)
    controller = read(root / "controller-result.json")
    require(controller["measurement_complete"] is (mode == "study")
            and controller["baseline_only"] is (mode == "feasibility")
            and controller["functional_only"] is (mode == "functional") and not (root / "failed-study.json").exists(),
            "incomplete or mislabeled run")
    verify_pin(controller["plan"], plan_path, mirror=mirror)
    name = "manifest" if mode == "study" else mode
    manifest = pinned(controller["manifest"], root / (name + ".json"), mirror=mirror)
    require(manifest["registration"] == plan["registration"]
            and manifest["schema"] == f"cigar.telemetry-overhead.{name}.v1", "manifest registration mismatch")
    expected = [(0, "disabled")] if mode == "feasibility" else [(0, "healthy"), (0, "outage")]
    if mode == "study":
        expected = [(i, m) for i, order in enumerate(numeric.treatment_order(17)) for m in order]
        host = pinned(controller["host_admission"], observed_path(plan["host_admission"], mirror), mirror=mirror)
        baseline = pinned(controller["feasibility_admission"],
                          observed_path(plan["feasibility_admission"], mirror), mirror=mirror)
        require(host["schema"] == "cigar.telemetry-overhead.dedicated-host.v1"
                and host["plan_sha256"] == args.plan_sha256 == baseline["plan_sha256"]
                and host["reserved"] is True and host["suspend_allowed"] is False
                and host["competing_benchmark_allowed"] is False and host["hardware_and_power_receipts"]
                and host["virtualization_disclosed"] is True
                and host["valid_until_epoch_ms"] > max(cell["start_at_ms"] for cell in manifest["cells"])
                and baseline["schema"] == "cigar.telemetry-overhead.baseline-review.v1"
                and baseline["baseline_only"] is True and baseline["passed"] is True,
                "missing dedicated host or baseline review")
    require([(r["block"], r["mode"]) for r in manifest["cells"]] == expected
            and len(controller["owners"]) == len(controller["cell_pins"]) == len(expected), "wrong treatment order")
    seen = set()
    cells = [review_cell(root, row, controller, i, plan, pins, seen, mirror=mirror)
             for i, row in enumerate(manifest["cells"])]
    require(all(a["terminal_ns"] <= b["start_ns"] for a, b in pairwise(cells))
            and int(controller["original_start_ns"]) <= cells[0]["start_ns"]
            and cells[-1]["terminal_ns"] <= int(controller["original_end_ns"])
            and int(controller["original_end_ns"]) - int(controller["original_start_ns"]) == 1_800_000_000_000,
            "overlapping or extended study")
    report = study_numerics(root, manifest) if mode == "study" else None
    return {"schema": "cigar.telemetry-overhead.installed-review.v1", "binding": bindings,
            "plan_sha256": args.plan_sha256, "manifest_sha256": controller["manifest"]["sha256"],
            "controller_sha256": digest(root / "controller-result.json"), "kind": mode, "cells": cells,
            "verified_inputs": len(pins), "numerics": report,
            "paired_checks_passed": mode == "study" and report["numerical_criteria_satisfied"],
            "independent_host_audit_required": True, "release_qualified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("feasibility", "functional", "study"), required=True)
    for key in ("plan", "candidate", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("plan-sha256", "candidate-sha256", "commit"):
        parser.add_argument("--" + key, required=True)
    args = parser.parse_args()
    receipt = review(args)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(receipt, output, sort_keys=True, indent=2, allow_nan=False)
    print(json.dumps({"kind": args.kind, "cycles": [c["cycles"] for c in receipt["cells"]],
                      "paired_checks_passed": receipt["paired_checks_passed"], "sha256": digest(args.output)}))
    raise SystemExit(0 if args.kind != "study" or receipt["paired_checks_passed"] else 1)
