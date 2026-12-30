"""SDK-free replay of installed mixed workload and separate storage fault evidence."""

import argparse
import errno
import hashlib
import json
import math
import statistics
import sys
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import endurance_clock_evidence as clocks
import endurance_evidence as memory
import store_state_evidence
from qualification_artifacts import WINDOWS, arguments, digest, endurance_inputs, inventory_hash, read, require

# Canonical ordered vector from the independent pre-treatment rendering reference.
INITIAL_RENDER_HASH = "7a2d360088698985422852a8ab12e107d8e17303634e0065b5888673f36ac94b"
MIXED_FIXTURE_SHA256 = "2dd2787c30eacfd348e72534f6afbb73648f6055c747f1e87d937073d6890175"
SLOTS = range(12)
MODES = ("sqlite-checkpoint.v1", "sqlite-rows.v1")


def check_events(events, expected):
    require([event["name"] for event in events] == [name for name, _ in expected], "missing or reordered check")
    for event, (name, code) in zip(events, expected, strict=True):
        value = event["observed"]
        require(event["passed"] is True, "reported operation failure")
        if code:
            require(value["status"] == "error" and value["code"] == code and value["dispatched"] is True,
                    "wrong maintenance refusal")
        else:
            require(value["status"] == "ok", "unsuccessful maintenance")
        if name in ("revoked-grant", "replaced-grant"):
            outcome = value["outcome"]
            require(outcome["status"] == "error" and outcome["dispatched"] is False
                    and outcome["code"] in ("Transport", "Authentication", "AccessDenied"),
                    "stale grant reached worker")
        if name.endswith(":all-documents"):
            require(value["documents"] in (256, 257)
                    and len(value["batch_digests"]) == math.ceil(value["documents"] / 16)
                    and all(memory.hexadecimal(d, 64) for d in value["batch_digests"]), "document coverage")


def phase_checks(phase, number):
    changed = (number - 1) % 12
    if phase == "mutation":
        return ([(f"agent-{i}:retain", None) for i in SLOTS]
                + [(f"agent-{changed}:submit", None), ("missing-review-abstains", None),
                   ("host-review-releases", None), ("mutation-revision", None)]
                + [(f"agent-{i}:revalidate", "Stale" if i == changed else None) for i in SLOTS]
                + [("old-review-stale", "Stale")] + [(f"agent-{i}:forget", None) for i in SLOTS]
                + [("configure", None)])
    if phase == "proposal":
        result = [("agent-0:proposal", None), ("agent-1:proposal", None), ("losing-proposal-conflicts", "Conflict")]
        for i in range(2):
            result.extend([(f"agent-{i}:proposal_status", None), ("proposal-receipt", None),
                           (f"agent-{i}:forget_proposal", None)])
        return result + [("configure", None)] * 12 + [
            ("agent-0:compile_probe", None), ("agent-1:compile_probe", "RequiredUnavailable")]
    require(phase in ("revocation", "renewal"), "unexpected restart")
    result = []
    for i in ([changed] if phase == "revocation" else SLOTS):
        result.append((f"agent-{i}:retain", None))
        if phase == "revocation":
            result.extend([("explicit-revoke", None), ("revoked-grant", None)])
        result.extend([("replaced-grant", None), ("configure", None), (f"agent-{i}:revalidate", "AccessDenied")])
    return result


def replay_operations(root, plan):
    samples = [{op: array("d") for op in ("compile", "forget")} for _ in SLOTS]
    count = 0
    rendered = None
    changed = set()
    checks = [(f"agent-{i}:all-documents", None) for i in SLOTS]
    coverage = {phase: 0 for phase in memory.PERIODS}
    previous = 0
    for row in clocks.rows(root / "observations.jsonl", clocks.MAX_ROW):
        kind = row["kind"]
        elapsed = row["elapsed_seconds"]
        require(elapsed - previous <= (30 if kind in ("maintenance-end", "final-verification") else 5),
                "primary observation gap")
        previous = elapsed
        if kind == "start":
            worker = row["worker_pid"]
            events = row["initial_checks"]
            for i in SLOTS:
                lang, module = ("node", "dist/context-api.js") if i % 2 else ("python", "broker.py")
                actor = events[i]["observed"]
                require(events[i]["name"] == f"agent-{i}:installed-{lang}" and events[i]["passed"] is True
                        and actor["status"] == "ok" and events[i + 12]["observed"]["documents"] == 256
                        and actor["sdk_sha256"] == plan["archive_bindings"][lang][module]
                        and actor["pid"] == row["actor_pids"][i]
                        and actor["version"] == (plan["node"] if i % 2 else plan["python"].split()[0]),
                        "wrong actor or installed module")
            check_events(events[12:], checks + [("warmup", None)] * 12)
        elif kind == "maintenance-end":
            phase = row["phase"]
            coverage[phase] += 1
            require(row["number"] == coverage[phase], "maintenance gap")
            check_events(row["checks"], phase_checks(phase, row["number"]))
            if phase == "mutation":
                changed.add((row["number"] - 1) % 12)
        elif kind == "cycle":
            values = row["observations"]
            require(len(values) == 12 and row["worker_pid"] == worker and count < 86430, "wrong mixed cohort")
            rss = row["rss_bytes"]
            require(len(rss) == 14 and all(type(v) is int and v > 0 for v in rss) and sum(rss) <= 2 * 1024**3,
                    "invalid aggregate memory")
            current = [v["rendered_sha256"] for v in values]
            if rendered is None:
                require(inventory_hash(current) == INITIAL_RENDER_HASH, "initial render differs from reference")
            else:
                require({i for i in SLOTS if current[i] != rendered[i]} == changed, "unexpected context change")
            rendered = current
            changed.clear()
            for i, value in enumerate(values):
                require(value["status"] == "ok" and memory.hexadecimal(current[i], 64), "failed cycle")
                for op in ("compile", "forget"):
                    call = value[op]
                    ms = call["elapsed_ms"]
                    require(call["status"] == "ok" and memory.number(ms) and ms >= 0, "failed operation")
                    samples[i][op].append(ms)
            count += 1
        elif kind == "final-verification":
            check_events(row["checks"], checks)
            for event in row["checks"]:
                require(event["observed"]["documents"] == 256 + int(coverage["proposal"] > 0),
                        "incomplete final document view")
    require(count and coverage == {k: (plan["configuration"]["seconds"] - 1) // v
                                   for k, v in memory.PERIODS.items()}, "incomplete workload")
    clients = []
    for i, series in enumerate(samples):
        client = {"slot": i, "runtime": "node" if i % 2 else "python", "cycles": count}
        for op, values in series.items():
            ordered = sorted(values)
            client[op] = {"median_ms": statistics.median(ordered), "p99_ms": ordered[math.ceil(count * 0.99) - 1]}
        clients.append(client)
    return {"clients": clients, "total_cycles": count * 12, "maintenance": coverage,
            "min_max_completion_ratio": 1}


def replay_faults(root, plan_hash, binding, endurance_hash, acceptance):
    require(digest(root / "plan.json") == plan_hash, "fault plan drift")
    plan, result = read(root / "plan.json"), read(root / "observations.json")
    fixture = Path(__file__).resolve().parents[1] / "tools/fixtures/installed-maintenance-v1.json"
    require(plan["binding"] == binding and plan["endurance_plan_sha256"] == endurance_hash
            and plan["fixture_sha256"] == digest(fixture)
            and read(root / "expected.json") == read(fixture)["expectation"]
            and plan["acceptance"] is acceptance and (not acceptance or plan["pressure"] is True)
            and result["complete"] is True and result["plan_sha256"] == plan_hash
            and set(result["modes"]) == set(MODES), "missing or mismatched matrix")
    for file in (Path(__file__).with_name("installed_storage_faults.py"), Path(store_state_evidence.__file__),
                 fixture.parents[1] / "installed_sdk_maintenance_node.mjs"):
        require(digest(file) == plan["scripts"][file.name] == digest(root / "harness" / file.name),
                "changed fault harness")
    if plan["pressure"]:
        volume = plan["volume"]
        require(binding["target"] == WINDOWS and volume["filesystem"] == "NTFS"
                and 8 * 1024**2 <= volume["capacity_bytes"] <= 256 * 1024**2
                and volume["marker_sha256"] == hashlib.sha256(b"").hexdigest(), "wrong pressure volume")
    verified = {}
    for mode, row in result["modes"].items():
        folder = root / mode
        require(row["stale"] == {"code": "Conflict", "dispatched": True}
                and row["lost_stage"] == {"code": "Stale", "dispatched": True}, "stale state revived")
        cases = ["after_ack", "before_commit"]
        databases = ["source", "backup", "restored"]
        operations = ["backup", "restore"]
        if mode == MODES[0]:
            cases.append("interrupt")
            databases.append("migrated")
            operations.append("migrate-to-rows")
            require((folder / "interrupted").is_dir(), "migration interruption missing")
        for case in cases:
            require(row[case]["pid"] > 0 and row[case]["exit"] == (1 if binding["target"] == WINDOWS else -9),
                    "missing process termination")
        for fault in ("malformed", "truncated", "wrong-domain", "denied-write"):
            control = folder / (fault + "-control.sqlite3")
            require(store_state_evidence.evaluate(control, root / "expected.json")["expected_state_matches"],
                    "invalid pre-fault control")
            original = control.read_bytes()
            expected = {"malformed": b"invalid header!!" + original[16:],
                        "truncated": original[:len(original) // 2]}.get(fault, original)
            database = folder / fault / "broker.sqlite3"
            codes = {"wrong-domain": {"Integrity"}, "denied-write": {"Unavailable", "Transport"}}
            require(row[fault]["code"] in codes.get(fault, {"Integrity", "Unavailable"})
                    and digest(database) == row[fault]["sha256"] and database.read_bytes() == expected,
                    "missing or mutated failure evidence")
        if plan["pressure"]:
            pressure = row["disk-full"]
            require(pressure["errno"] == errno.ENOSPC and 0 <= pressure["free"] <= 65536
                    and pressure["code"] == "Transport" and pressure["dispatched"] is None,
                    "missing disk-full reconciliation")
            databases.append("recovered")
        require([r["operation"] for r in row["commands"]] == operations
                and len({r["result"]["evidence_sha256"] for r in row["commands"]}) == 1
                and row["databases"]["backup"] == row["databases"]["source"], "backup/restore chain mismatch")
        for command in row["commands"]:
            require(command["worker_stopped"] is True and command["activated"] is False
                    and command["result"]["verified"] is True and command["result"]["source_modified"] is False,
                    "maintenance failed")
        for name in databases:
            path = folder / name / "broker.sqlite3"
            decoded = store_state_evidence.evaluate(path, root / "expected.json")
            require(decoded["input_stable"] and decoded["expected_state_matches"]
                    and decoded["sqlite_schema"] == (3 if mode == MODES[1] or name == "migrated" else 1)
                    and digest(path) == row["databases"][name], "database or lineage differs")
            if name in ("restored", "migrated"):
                probe = row[name]
                require(probe["runtime"] == "node" and probe["worker_sha256"] == binding["worker_sha256"]
                        and probe["database_sha256"] == digest(path) and probe["stale_cas_refusal"] == "Conflict"
                        and probe["receipt_status"] == ("unknown" if name == "migrated" else "admitted")
                        and probe["cleanup_complete"] is True, "Node activation mismatch")
        verified[mode] = databases
    return {"plan_sha256": plan_hash, "observations_sha256": digest(root / "observations.json"),
            "verified_stores": verified, "disk_full": plan["pressure"], "windows_matrix": acceptance}


def replay(args):
    directory = args.endurance
    plan, binding = endurance_inputs(directory, args.plan_sha256, args.candidate, args.candidate_sha256, args.commit)
    config = plan["configuration"]
    acceptance = config["purpose"] == "acceptance"
    require(plan["schema"] == "cigar.broker-endurance-plan.v1" and plan["fixture_sha256"] == MIXED_FIXTURE_SHA256
            and plan["model_mode"] == "none" and config["purpose"] in ("acceptance", "diagnostic")
            and config["mode"] == config["study"] + "-" + config["purpose"]
            and config["agents"] == 12 and config["runtime"] == "mixed" and config["storage"] == "sqlite"
            and config["storage_mode"] in MODES and config["periods_seconds"] == memory.PERIODS
            and config["max_maintenance_seconds"] == 30 and config["max_unexplained_gap_seconds"] == 5
            and config["max_observation_bytes"] == config["max_total_rss_bytes"] == 2 * 1024**3
            and config["lease_ms"] == 300_000 and config["cadence_seconds"] == 1
            and type(config["seconds"]) is int and 60 <= config["seconds"] <= 86400, "wrong workload")
    if acceptance:
        require(plan["platform"] == WINDOWS and config["study"] == "windows-mixed" and plan["dedicated_host"] is True
                and config["seconds"] == 86400 and "resource_sample_seconds" not in config, "wrong Windows profile")
    report = read(directory / "result.json")
    clocks_result = clocks.replay(directory)
    require(report["status"] == "passed" and report["failure"] is None and report["plan_sha256"] == args.plan_sha256
            and report["observations_sha256"] == clocks_result["inputs_sha256"]["observations.jsonl"]
            and report["process_observations_sha256"] == clocks_result["inputs_sha256"]["process-observations.jsonl"],
            "producer incomplete or digest mismatch")
    plan_path = directory / "memory-plan.json"
    expected = {"worker": binding["worker_sha256"], "python_archive": binding["archives"]["python"],
                "node_archive": binding["archives"]["node"], "python_executable": plan["python_executable_sha256"],
                "node_executable": plan["node_executable_sha256"], "fixture": plan["fixture_sha256"],
                "producer": digest(directory / "harness/broker_endurance.py"),
                "reducer": digest(directory / "harness/endurance_evidence.py")}
    registered = memory.configuration(config["study"], config["purpose"], plan["platform"], args.commit, expected)
    require(read(plan_path) == registered and digest(plan_path) == plan["memory_plan_sha256"], "process plan drift")
    operations = replay_operations(directory, plan)
    require(report["measurements"]["total_cycles"] == operations["total_cycles"], "cycle count mismatch")
    process = None
    if acceptance:
        process = memory.replay(registered, directory / "process-observations.jsonl")
        require(process["observations_sha256"] == report["process_observations_sha256"]
                and process["peak_aggregate_rss_bytes"] <= config["max_total_rss_bytes"]
                and process["maintenance"] == operations["maintenance"] and process["worker_replacements"] == 0,
                "process replay differs")
    faults = replay_faults(args.faults, args.fault_plan_sha256, binding, args.plan_sha256, acceptance)
    require(all(clocks.digest(directory / key) == value for key, value in clocks_result["inputs_sha256"].items()),
            "journals changed during replay")
    return {"schema": "cigar.installed-mixed-review.v1", "binding": binding, "operations": operations,
            "clocks": clocks_result, "memory": process, "faults": faults, "diagnostic": not acceptance,
            "windows_checks_passed": acceptance and process["memory_and_cadence_qualified"],
            "host_audit_required": True, "release_qualified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.add_argument("--faults", type=Path, required=True)
    parser.add_argument("--fault-plan-sha256", required=True)
    args = parser.parse_args()
    receipt = replay(args)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(receipt, output, indent=2, sort_keys=True, allow_nan=False)
    print(json.dumps({"diagnostic": receipt["diagnostic"], "windows_checks_passed": receipt["windows_checks_passed"],
                      "cycles": receipt["operations"]["total_cycles"], "sha256": digest(args.output)}))
    raise SystemExit(0 if receipt["diagnostic"] or receipt["windows_checks_passed"] else 1)
