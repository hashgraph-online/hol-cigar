"""Bounded committed application-BLOB trace, never numerical acceptance."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, cast

from durable_graph_phase import admit_output, finalize, identities
from durable_logical_trace_fixture import LABELS, SEQUENCES, expectations, fixture
from durable_logical_write_evidence import Ledger, copy_binding, load_copy
from durable_update_ownership import run_actor
import store_state_evidence as state_reader

SOURCES = (
    "durable_logical_trace.py",
    "durable_logical_trace_fixture.py",
    "durable_logical_trace_actor.py",
    "durable_logical_trace_actor.mjs",
    "durable_logical_write_evidence.py",
    "durable_update_ownership.py",
    "durable_update_snapshot.py",
    "store_state_evidence.py",
    "durable_graph_phase.py",
    "durable_graph_phase_fixture.py",
)
WORKERS = {
    "reference": "6b58a6470d45cd5c1389b612923c23d6170d9f117300359f5e5bbdff04366279",
    "candidate": "fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d",
}


def input_identity(
    bindings_path: Path, bindings: dict[str, Any], source: Path, frozen: Path
) -> dict[str, Any]:
    paths = [bindings_path]
    paths.extend(source / name for name in SOURCES)
    paths.extend(frozen / name for name in SOURCES)
    selectors = {}
    for runtime in ("python", "node"):
        resolved = Path(bindings[runtime]).resolve(strict=True)
        paths.append(resolved)
        selectors[runtime] = {"selector": bindings[runtime], "resolved": str(resolved)}
    sdk_selectors = {}
    for variant, selected in bindings["variants"].items():
        paths.append(Path(selected["worker"]))
        for runtime in ("python", "node"):
            selector = Path(selected[runtime + "_sdk"])
            sdk = selector.resolve(strict=True)
            sdk_selectors[variant + "/" + runtime] = {
                "selector": str(selector),
                "resolved": str(sdk),
            }
            paths.extend(
                path for path in sdk.rglob("*") if path.is_file() or path.is_symlink()
            )
    return {
        "files": identities(paths),
        "runtime_selectors": selectors,
        "sdk_selectors": sdk_selectors,
    }


def verify(raw: dict[str, Any], variant: str) -> None:
    if (
        raw.get("status") != "ok"
        or raw.get("owner_closed") is not True
        or raw.get("primary_mutation_retry") is not False
    ):
        raise ValueError("TraceActorIncomplete")
    if len(raw["setup"]) != 5 or len(raw["updates"]) != 4:
        raise ValueError("TraceOperationCoverage")
    planned = fixture()
    for observed, update in zip(raw["updates"], planned["updates"], strict=True):
        if observed["label"] != update["label"] or observed["status"] != "ok":
            raise ValueError("TraceUpdateOrder")
        if (
            observed["before"]["version"] != update["before"]
            or observed["after"]["version"] != update[variant + "_after"]
            or observed["before"]["epoch"] != observed["after"]["epoch"]
        ):
            raise ValueError("TraceSourceRevision")
        started, finished = observed["started_ns"], observed["finished_ns"]
        if (
            type(started) is not str
            or type(finished) is not str
            or not started.isdecimal()
            or not finished.isdecimal()
            or int(finished) < int(started)
        ):
            raise ValueError("TraceObservedInterval")
        counter = observed["native_application_bytes"]
        if (variant == "reference" and counter is not None) or (
            variant == "candidate" and (type(counter) is not int or counter < 0)
        ):
            raise ValueError("TraceCounterType")
    if len(raw["snapshots"]) != len(LABELS):
        raise ValueError("TraceSnapshotCoverage")
    for label, sequence, record in zip(
        LABELS, SEQUENCES, raw["snapshots"], strict=True
    ):
        detail = record["decoder"]
        if (
            record["label"] != label
            or record["status"] != "verified-development-evidence"
            or record["identity_integer_encoding"] != "decimal-string.v1"
            or detail["expected_state_matches"] is not True
            or detail["input_stable"] is not True
        ):
            raise ValueError("TraceSnapshotProfile")
        counters = tuple(
            detail[key] for key in ("sequence", "anchor_sequence", "journal_records")
        )
        if any(type(value) is not int for value in counters) or counters != (
            sequence,
            max(0, sequence - 3),
            min(sequence, 3),
        ):
            raise ValueError("TraceRetentionSchedule")
    restored = raw["restore"]
    restore_counter = restored["native_application_bytes"]
    if (variant == "reference" and restore_counter is not None) or (
        variant == "candidate"
        and (type(restore_counter) is not int or restore_counter < 0)
    ):
        raise ValueError("TraceCounterType")
    final_version = "7"
    if (
        restored["old_revision"]["version"] != final_version
        or restored["current_revision"]["version"] != final_version
        or restored["old_revision"]["epoch"] == restored["current_revision"]["epoch"]
    ):
        raise ValueError("TraceRecoveryAuthority")
    for field, code, dispatched in (
        ("withdrawn_dependency", "RequiredUnavailable", True),
        ("old_cas", "Conflict", True),
        ("old_grant", "Transport", False),
        ("old_ticket", "AccessDenied", True),
    ):
        if (
            restored[field] != {"code": code, "dispatched": dispatched}
            or type(restored[field]["dispatched"]) is not bool
        ):
            raise ValueError("TraceRefusalDisposition")
    expected = planned["inserted"]
    context = restored["healthy_context"]
    if context["text"] != expected["text"] or len(context["citations"]) != 1:
        raise ValueError("TraceRecoveredContext")
    citation = context["citations"][0]
    if (
        citation["node_id"] != "d"
        or citation["source"] != "docs"
        or citation["start_line"] != 3
        or citation["end_line"] != 3
        or type(citation["start_line"]) is not int
        or type(citation["end_line"]) is not int
    ):
        raise ValueError("TraceRecoveredCitation")


def account_case(case: Path, raw: dict[str, Any], variant: str) -> list[dict[str, Any]]:
    verify(raw, variant)
    expected = expectations(variant)
    copies = {}
    for label, observed in zip(LABELS, raw["snapshots"], strict=True):
        directory = case / ("snapshot-" + label)
        saved = json.loads((directory / "result.json").read_bytes())
        stdout = json.loads(
            (case / ("snapshot-helper-" + label + ".stdout")).read_bytes()
        )
        if observed != saved or observed != stdout:
            raise ValueError("SnapshotRecordFidelity")
        request = json.loads(
            (case / ("snapshot-helper-" + label + ".config.json")).read_bytes()
        )
        if (
            request["expected"] != expected[label]
            or request["output"] != str(directory)
            or request["label"] != label
            or request["database"] != str(case / "store/broker.sqlite3")
        ):
            raise ValueError("SnapshotRequestChanged")
        copies[label] = load_copy(
            directory / "broker.sqlite3", expected[label], closed_copy=True
        )
        detail = observed["decoder"]
        binding = copy_binding(copies[label].identity)
        if (
            binding != detail["inputs"]["database"]
            or binding != detail["inputs_after"]["database"]
            or type(observed["copy_bytes"]) is not int
            or observed["copy_bytes"] != copies[label].identity["size"]
        ):
            raise ValueError("SnapshotCapturedFileIdentityMismatch")
        expected_file = directory / "expected.json"
        expectation_binding = copy_binding(
            state_reader.file_identity(expected_file, state_reader.MAX_BYTES)
        )
        if (
            state_reader.decode(expected_file.read_bytes()) != expected[label]
            or expectation_binding != detail["inputs"]["expected"]
            or expectation_binding != detail["inputs_after"]["expected"]
        ):
            raise ValueError("SnapshotExpectedFileIdentityMismatch")
        if (
            copies[label].sequence != detail["sequence"]
            or copies[label].anchor != detail["anchor_sequence"]
            or copies[label].identity["sha256"] != observed["copy_sha256"]
        ):
            raise ValueError("SnapshotCopyBindingMismatch")
        operation = (
            "initialize"
            if label == "initialized"
            else "set_edge"
            if label == "seeded"
            else "resume"
            if label == "restored-closed"
            else "patch_source"
            if variant == "candidate"
            else "replace_source"
        )
        if copies[label].event["operation"] != operation:
            raise ValueError("RegisteredEventOperationMismatch")
    ordered = Ledger()
    # Initialize/seed gap is setup, deliberately not reconstructed or summed.
    for index, label in enumerate(LABELS[2:]):
        prior = LABELS[index + 1]
        counter = (
            raw["restore"]["native_application_bytes"]
            if label == "restored-closed"
            else raw["updates"][index]["native_application_bytes"]
        )
        ordered.append(
            copies[prior], copies[label], outcome="ok", native_application_bytes=counter
        )
    return cast(list[dict[str, Any]], ordered.records)


def run(bindings_path: Path, output: Path) -> None:
    bindings = json.loads(bindings_path.read_bytes())
    if os.environ.get("PYTHONDONTWRITEBYTECODE") != "1":
        raise ValueError("NoBytecodeEnvironmentRequired")
    if set(bindings["variants"]) != {"reference", "candidate"}:
        raise ValueError("TraceVariantBindings")
    source = Path(__file__).resolve().parent
    admit_output(output, bindings, source.parent)
    for variant, selected in bindings["variants"].items():
        if identities([Path(selected["worker"])])[0]["sha256"] != WORKERS[variant]:
            raise ValueError("RegisteredWorkerMismatch")
    output.mkdir(exist_ok=False)
    frozen = output / "harness"
    frozen.mkdir()
    for name in SOURCES:
        with (frozen / name).open("xb") as handle:
            handle.write((source / name).read_bytes())
    baseline = input_identity(bindings_path, bindings, source, frozen)
    with (output / "input-bindings.json").open("x") as handle:
        handle.write(json.dumps(baseline, indent=2) + "\n")
    result: dict[str, Any] = {
        "passed": False,
        "cases": [],
        "release_qualified": False,
        "performance_qualified": False,
        "physical_write_bytes_qualified": False,
        "scope": "per-ACK committed application-BLOB accounting; variant-specific noop semantics; helper wall time observed, total cache/load overhead unqualified",
    }
    try:
        for runtime in ("python", "node"):
            for variant in ("reference", "candidate"):
                if input_identity(bindings_path, bindings, source, frozen) != baseline:
                    raise ValueError("InputDriftStopsFutureCases")
                case = output / (runtime + "-" + variant)
                case.mkdir()
                selected = bindings["variants"][variant]
                config = {
                    "fixture": fixture(),
                    "expectations": expectations(variant),
                    "sdk": selected[runtime + "_sdk"],
                    "worker": selected["worker"],
                    "variant": variant,
                    "directory": str(case / "store"),
                    "output": str(case),
                    "snapshot_python": bindings["python"],
                    "snapshot_helper": str(frozen / "durable_update_snapshot.py"),
                }
                body = (json.dumps(config, separators=(",", ":")) + "\n").encode()
                if len(body) > 512 * 1024:
                    raise ValueError("TraceConfigurationBound")
                with (case / "actor-config.json").open("xb") as handle:
                    handle.write(body)
                actor = frozen / (
                    "durable_logical_trace_actor.py"
                    if runtime == "python"
                    else "durable_logical_trace_actor.mjs"
                )
                ownership = run_actor(
                    [bindings[runtime], str(actor)],
                    body,
                    case,
                    timeout=300,
                    stdout_limit=1024 * 1024,
                )
                entry = {"runtime": runtime, "variant": variant, "ownership": ownership}
                result["cases"].append(entry)
                if (
                    ownership["cleanup_complete"] is not True
                    or ownership["complete"] is not True
                ):
                    raise ValueError("ActorFailureStopsFutureCases")
                raw = json.loads((case / "raw.json").read_bytes())
                expected_origin = Path(selected[runtime + "_sdk"]) / (
                    "cigar_sdk/__init__.py" if runtime == "python" else "context-api.js"
                )
                if raw["sdk_loaded_from"] != str(expected_origin.resolve(strict=True)):
                    raise ValueError("InstalledSdkOriginMismatch")
                records = account_case(case, raw, variant)
                entry["ledger_entries"] = records
                entry["primary_application_blob_bytes"] = sum(
                    record["application_blob_bytes"]
                    for record in records
                    if record["primary_update_eligible"]
                )
                entry["setup_accounted"] = False
                entry["observer_elapsed_ns"] = raw.get("observer_elapsed_ns")
        result["passed"] = True
    except Exception as error:
        result["error_class"] = type(error).__name__
        result["error_code"] = str(error) if type(error) is ValueError else None
        raise
    finally:
        finalize(
            output,
            result,
            lambda: input_identity(bindings_path, bindings, source, frozen) == baseline,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.bindings, args.output)
