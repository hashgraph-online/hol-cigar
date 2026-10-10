"""Freeze/run/export label-blind retrieval cells; development source prototype.

Integrity bindings are not publisher authentication or independent split review.
No code in this module reads the scorer's annotation task inventory.
"""
from __future__ import annotations

import hashlib
import random
import re
import sys
import argparse
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from retrieval_producer_protocol import BASELINE_METHODS, BOUNDS, BUDGETS, DOMAINS, GRAPH_LIMITS, METHODS, REQUEST_SETTINGS, authorized, closed, decode, encoded, require, validate_workload

MAX_FILE = 512 * 1024 * 1024
SOURCE_NAMES = ("retrieval_producer.py", "retrieval_producer_protocol.py", "retrieval_actor.py",
                "retrieval_actor.mjs", "retrieval_observation_evidence.py", "durable_update_ownership.py")


def source_closure(registration: dict[str, Any], registration_path: Path) -> None:
    sources = registration["sources"]
    origins = registration["origin_sources"]
    require(type(sources) is list and type(origins) is list
            and len(sources) == len(origins) == len(SOURCE_NAMES), "ExactProducerSourceClosure")
    require({Path(record["path"]).name for record in sources} == set(SOURCE_NAMES)
            and {Path(record["path"]).name for record in origins} == set(SOURCE_NAMES), "ExactProducerSourceClosure")
    by_name = {Path(record["path"]).name: record for record in sources}
    original = {Path(record["path"]).name: record for record in origins}
    for name in SOURCE_NAMES:
        retained = by_name[name]
        origin = closed(original[name], {"path", "sha256", "bytes"})
        require(Path(retained["path"]) == registration_path.parent / "producer" / name
                and type(origin["path"]) is str and Path(origin["path"]).is_absolute()
                and type(origin["bytes"]) is int and origin["bytes"] == retained["bytes"]
                and type(origin["sha256"]) is str and origin["sha256"] == retained["sha256"],
                "OriginalRetainedSourceCorrespondence")
        check_binding(retained)
    for name in ("retrieval_producer.py", "durable_update_ownership.py", "retrieval_observation_evidence.py",
                 "retrieval_producer_protocol.py"):
        path = Path(__file__).resolve().parent / name
        target = by_name[name]
        require(str(path) in {target["path"], original[name]["path"]}
                and binding(path)["sha256"] == target["sha256"]
                and binding(path)["bytes"] == target["bytes"], "ExecutingProducerSourceDrift")
    import durable_update_ownership
    import retrieval_observation_evidence
    import retrieval_producer_protocol

    executing = [Path(__file__).resolve(), Path(durable_update_ownership.__file__).resolve(),
                 Path(retrieval_observation_evidence.__file__).resolve(),
                 Path(retrieval_producer_protocol.__file__).resolve()]
    for path in executing:
        target = by_name[path.name]
        require(str(path) in {target["path"], original[path.name]["path"]}
                and binding(path)["sha256"] == target["sha256"]
                and binding(path)["bytes"] == target["bytes"], "ExecutingProducerSourceDrift")


def sdk_closure(record: dict[str, Any]) -> None:
    closed(record, {"sdk_module", "sdk_root", "sdk_files", "worker", "runtime"})
    require(type(record["sdk_root"]) is str, "SdkRootRequired")
    root = Path(record["sdk_root"])
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(), "CanonicalSdkRoot")
    require(type(record["sdk_files"]) is list and 0 < len(record["sdk_files"]) <= 10000, "SdkClosureBound")
    paths = []
    total = 0
    entries = 0
    for path in root.rglob("*"):
        entries += 1
        require(entries <= 20000, "SdkClosureBound")
        require(not path.is_symlink(), "SdkSymlinkRefused")
        if path.is_file():
            paths.append(path)
            total += path.stat().st_size
            require(len(paths) <= 10000 and total <= 1024**3, "SdkClosureBound")
        else:
            require(path.is_dir(), "SdkNonregularRefused")
    declared = [Path(descriptor["path"]) for descriptor in record["sdk_files"]]
    require(len(declared) == len(set(declared)) and set(paths) == set(declared), "SdkMembershipChanged")
    require(Path(record["sdk_module"]["path"]) in paths, "SdkEntryMembership")
    for descriptor in [record["sdk_module"], record["worker"], record["runtime"], *record["sdk_files"]]:
        check_binding(descriptor)


def registered_methods(registration: dict[str, Any]) -> tuple[str, ...]:
    """Separate baseline feasibility from the original complete comparison.

    The v2 profile contains no candidate descriptor or cell. It cannot establish
    retrieval benefit or substitute for the four-treatment final matrix.
    """
    if registration["schema"] == "cigar.retrieval-registration.v1":
        return METHODS
    require(registration["schema"] == "cigar.retrieval-registration.v2"
            and registration.get("phase") == "baseline-only"
            and registration.get("methods") == list(BASELINE_METHODS), "BaselinePhaseRequired")
    return BASELINE_METHODS


def treatment_parity(treatments: Any, methods: tuple[str, ...] = METHODS) -> None:
    require(type(treatments) is dict and set(treatments) == set(methods),
            "FourTreatmentsRequired" if methods == METHODS else "BaselineTreatmentsRequired")
    for runtime in ("python", "node"):
        for method in ("released-014-hook", "flat-lexical"):
            require(encoded(treatments[method][runtime]) == encoded(treatments["released-014-default"][runtime]),
                    "SameReleasedRendererRequired")


def publish(path: Path, body: bytes) -> None:
    with path.open("xb") as stream:
        stream.write(body)


def case_artifacts(directory: Path) -> list[dict[str, Any]]:
    allowed = {"pending.json", "envelope.json", "guardian-command.json", "actor-ownership.json",
               "guardian-birth.json", "guardian-terminal.json", "raw.json", "stderr.log",
               "guardian-birth.json.pending", "guardian-terminal.json.pending", "artifacts/events.jsonl"}
    paths = []
    entries = list(directory.iterdir())
    require(len(entries) <= 16, "CaseMembershipBound")
    for entry in entries:
        require(not entry.is_symlink(), "CaseSymlinkRefused")
        if entry.name == "artifacts":
            children = list(entry.iterdir())
            require(len(children) <= 1, "CaseMembershipBound")
            entries_for_role = children
        else:
            entries_for_role = [entry]
        for path in entries_for_role:
            require(path.relative_to(directory).as_posix() in allowed and path.is_file() and not path.is_symlink(),
                    "UnknownCaseArtifactRefused")
            paths.append(path)
    return [binding(path) for path in sorted(paths)]


def retained(path: Path, target: Path) -> dict[str, Any]:
    before = binding(path)
    body = path.read_bytes()
    require(hashlib.sha256(body).hexdigest() == before["sha256"] and binding(path) == before, "RetentionDrift")
    publish(target, body)
    return binding(target)


def freeze(workload_path: Path, treatments: dict[str, Any], output: Path, seed: int,
           counter: dict[str, Any] | None = None, *, baseline_only: bool = False) -> dict[str, Any]:
    """Emit the complete paired runtime/treatment/budget order before execution.

    Supplier annotations are neither accepted nor copied. A counter descriptor
    registers a trusted external ordinary-token tool; it confers no trust itself.
    """
    require(type(seed) is int and 0 <= seed < 2**32, "OrderSeed")
    require(type(baseline_only) is bool, "PlainBaselinePhaseRequired")
    methods = BASELINE_METHODS if baseline_only else METHODS
    workload_binding = binding(workload_path)
    require(workload_binding["bytes"] <= 64 * 1024 * 1024, "WorkloadBound")
    workload = validate_workload(decode(workload_path.read_bytes()))
    require({task["domain"] for task in workload["tasks"]} == set(DOMAINS), "ThreeDomainsRequired")
    require(type(treatments) is dict and set(treatments) == set(methods),
            "FourTreatmentsRequired" if methods == METHODS else "BaselineTreatmentsRequired")
    for treatment in treatments.values():
        require(type(treatment) is dict and set(treatment) == {"python", "node"}, "PairedRuntimesRequired")
        for record in treatment.values():
            sdk_closure(record)
    treatment_parity(treatments, methods)
    root = Path(__file__).resolve().parent
    source_names = SOURCE_NAMES
    origins = [binding(root / name) for name in source_names]
    require(output.is_absolute() and not output.exists()
            and output.parent.resolve(strict=True) == output.parent, "CanonicalFreshStudy")
    protected = [root.parent, workload_path.parent]
    protected.extend(Path(record["sdk_root"]) for treatment in treatments.values()
                     for record in treatment.values())
    require(all(not output.is_relative_to(path) for path in protected), "OutputInsideProtectedInputs")
    cells = [{"task": task["id"], "method": method, "budget": budget, "runtime": runtime}
             for task in workload["tasks"] for method in methods for budget in BUDGETS
             for runtime in ("python", "node")]
    random.Random(seed).shuffle(cells)
    output.mkdir(mode=0o700)
    source_directory = output / "producer"
    source_directory.mkdir(mode=0o700)
    sources = [retained(root / name, source_directory / name) for name in source_names]
    workload_binding = retained(workload_path, output / "workload.json")
    registration: dict[str, Any] = {"schema": "cigar.retrieval-registration.v1", "workload": workload_binding,
                    "treatments": treatments, "cells": cells, "sources": sources, "origin_sources": origins,
                    "graph_limits": dict(GRAPH_LIMITS),
                    "packing": "greedy-skip-optional.v1", "external_counter": counter,
                    "request_settings": dict(REQUEST_SETTINGS), "bounds": dict(BOUNDS),
                    "eligibility": {"release_qualified": False, "label_review": "external-pending",
                                    "runtime_qualification": "pending", "order_seed": seed}}
    if baseline_only:
        registration.update(schema="cigar.retrieval-registration.v2", phase="baseline-only",
                            methods=list(BASELINE_METHODS))
    body = encoded(registration)
    require(len(body) <= 4 * 1024**2, "RegistrationBound")
    publish(output / "registration.json", body)
    return registration


def binding(path: Path) -> dict[str, Any]:
    require(not any(part in {".aws", ".ssh", ".git", ".codex", ".agents", "credentials", "secrets"}
                    or part.startswith(".env") for part in path.parts), "ProtectedInputPathRefused")
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
            and not path.is_symlink(), "CanonicalBoundFile")
    before = path.stat()
    require(before.st_size <= MAX_FILE, "BoundFileSize")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while body := stream.read(1024 * 1024):
            digest.update(body)
    after = path.stat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "BindingDrift")
    return {"path": str(path), "sha256": digest.hexdigest(), "bytes": before.st_size}


def check_binding(record: Any) -> Path:
    closed(record, {"path", "sha256", "bytes"})
    require(type(record["path"]) is str and type(record["sha256"]) is str
            and len(record["sha256"]) == 64 and type(record["bytes"]) is int
            and 0 <= record["bytes"] <= MAX_FILE, "PlainFileBinding")
    path = Path(record["path"])
    require(binding(path) == record, "BoundInputChanged")
    return path


def read_registration(descriptor: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    registration_path = check_binding(descriptor)
    require(registration_path.stat().st_size <= 4 * 1024 * 1024, "RegistrationBound")
    registration = decode(registration_path.read_bytes())
    require(type(registration) is dict, "ProspectiveRegistrationRequired")
    keys = {"schema", "workload", "treatments", "cells", "sources", "origin_sources", "graph_limits",
            "packing", "external_counter", "eligibility", "request_settings", "bounds"}
    if registration.get("schema") == "cigar.retrieval-registration.v2":
        keys |= {"phase", "methods"}
    closed(registration, keys)
    methods = registered_methods(registration)
    require(registration["packing"] == "greedy-skip-optional.v1", "ProspectiveRegistrationRequired")
    require(encoded(registration["request_settings"]) == encoded(REQUEST_SETTINGS)
            and encoded(registration["bounds"]) == encoded(BOUNDS)
            and encoded(registration["graph_limits"]) == encoded(GRAPH_LIMITS), "RegisteredProfileRequired")
    workload_path = check_binding(registration["workload"])
    require(workload_path.stat().st_size <= 64 * 1024 * 1024, "WorkloadBound")
    workload = validate_workload(decode(workload_path.read_bytes()))
    require({task["domain"] for task in workload["tasks"]} == set(DOMAINS), "ThreeDomainsRequired")
    source_closure(registration, registration_path)
    cells = registration["cells"]
    expected = {(task["id"], method, budget, runtime) for task in workload["tasks"]
                for method in methods for budget in BUDGETS for runtime in ("python", "node")}
    require(type(cells) is list and len(cells) == len(expected)
            and {tuple(cell[key] for key in ("task", "method", "budget", "runtime")) for cell in cells} == expected,
            "CompleteUniqueMatrixRequired")
    for cell in cells:
        closed(cell, {"task", "method", "budget", "runtime"})
        require(type(cell["budget"]) is int, "PlainBudgetRequired")
    seed = registration["eligibility"]["order_seed"]
    require(type(seed) is int and 0 <= seed < 2**32, "OrderSeed")
    ordered = [{"task": task["id"], "method": method, "budget": budget, "runtime": runtime}
               for task in workload["tasks"] for method in methods for budget in BUDGETS
               for runtime in ("python", "node")]
    random.Random(seed).shuffle(ordered)
    require(encoded(cells) == encoded(ordered), "OriginalMatrixOrderRequired")
    require(type(registration["treatments"]) is dict and set(registration["treatments"]) == set(methods),
            "FourTreatmentsRequired" if methods == METHODS else "BaselineTreatmentsRequired")
    for treatment in registration["treatments"].values():
        require(type(treatment) is dict and set(treatment) == {"python", "node"}, "PairedRuntimesRequired")
        for record in treatment.values():
            sdk_closure(record)
    treatment_parity(registration["treatments"], methods)
    return registration, workload


def admit_cell(envelope: Any) -> dict[str, Any]:
    closed(envelope, {"schema", "registration", "cell", "output"})
    require(envelope["schema"] == "cigar.retrieval-cell-envelope.v1"
            and type(envelope["cell"]) is int, "CellEnvelope")
    registration, workload = read_registration(envelope["registration"])
    cells = registration["cells"]
    require(0 <= envelope["cell"] < len(cells), "CellIndex")
    cell = closed(cells[envelope["cell"]], {"task", "method", "budget", "runtime"})
    treatment = registration["treatments"][cell["method"]][cell["runtime"]]
    sdk_closure(treatment)
    require(type(treatment["sdk_files"]) is list and 0 < len(treatment["sdk_files"]) <= 10000,
            "SdkClosureBound")
    for descriptor in treatment["sdk_files"]:
        check_binding(descriptor)
    sdk = check_binding(treatment["sdk_module"])
    worker = check_binding(treatment["worker"])
    check_binding(treatment["runtime"])
    output = Path(envelope["output"])
    require(output.is_absolute() and output.resolve(strict=True) == output and output.is_dir()
            and not any(output.iterdir()), "PrivateEmptyCellDirectory")
    require(not output.is_relative_to(Path(envelope["registration"]["path"]).parent)
            and all(not output.is_relative_to(Path(record["sdk_root"]))
                    for treatment in registration["treatments"].values() for record in treatment.values())
            and not output.is_relative_to(Path(__file__).resolve().parents[1]), "OutputInsideProtectedInputs")
    task = next(task for task in workload["tasks"] if task["id"] == cell["task"])
    require(len(authorized(workload, task)) <= 4096, "AggregateRendererQuota")
    return {**cell, "workload": workload, "task": task, "sdk_module": str(sdk), "worker": str(worker),
            "output": str(output), "graph_limits": registration["graph_limits"]}


def run(registration_path: Path, output: Path) -> dict[str, Any]:
    """Execute the frozen matrix once, retaining failed cells and raw outcomes.

    This development constructor is not an isolated-host acceptance attestation.
    Native execution must be separately authorized on an eligible host.
    """
    descriptor = binding(registration_path)
    registration, _ = read_registration(descriptor)
    from durable_update_ownership import run_actor
    require(output.is_absolute() and not output.exists() and output.parent.resolve(strict=True) == output.parent
            and not output.is_relative_to(registration_path.parent), "FreshRunOutsideRegistration")
    require(not output.is_relative_to(Path(__file__).resolve().parents[1])
            and all(not output.is_relative_to(Path(record["sdk_root"]))
                    for treatment in registration["treatments"].values() for record in treatment.values()),
            "OutputInsideProtectedInputs")
    require(type(registration.get("cells")) is list and len(registration["cells"]) <= 98304,
            "MatrixBound")
    output.mkdir(mode=0o700)
    attempts = []
    for index, cell in enumerate(registration["cells"]):
        directory = output / f"cell-{index:06d}"
        directory.mkdir(mode=0o700)
        artifacts = directory / "artifacts"
        artifacts.mkdir(mode=0o700)
        envelope = {"schema": "cigar.retrieval-cell-envelope.v1", "registration": descriptor,
                    "cell": index, "output": str(artifacts)}
        admit_cell(envelope)
        treatment = registration["treatments"][cell["method"]][cell["runtime"]]
        runtime = check_binding(treatment["runtime"])
        actor_name = "retrieval_actor.py" if cell["runtime"] == "python" else "retrieval_actor.mjs"
        actor = next(check_binding(source) for source in registration["sources"]
                     if Path(source["path"]).name == actor_name)
        command = ([str(runtime), "-I", "-B", str(actor)]
                   if cell["runtime"] == "python" else [str(runtime), str(actor)])
        row = {"index": index, "cell": cell, "status": "pending", "command": command}
        publish(directory / "envelope.json", encoded(envelope))
        publish(directory / "pending.json", encoded(row))
        try:
            row["ownership"] = run_actor(command, encoded(envelope), directory,
                                          timeout=300, stdout_limit=16 * 1024**2, stderr_limit=1024**2)
            row["status"] = "retained"
        except Exception as error:
            row["status"] = "error"
            row["error_class"] = type(error).__name__
        row["artifacts"] = case_artifacts(directory)
        publish(directory / "attempt.json", encoded(row))
        attempts.append({"index": index, "cell": cell, "attempt": binding(directory / "attempt.json")})
    result = {"schema": "cigar.retrieval-run.v1", "registration": descriptor,
              "attempts": attempts, "release_qualified": False, "isolated_host_qualified": False}
    if registration["schema"] == "cigar.retrieval-registration.v2":
        result.update(schema="cigar.retrieval-run.v2", phase="baseline-only", methods=list(BASELINE_METHODS))
    publish(output / "result.json", encoded(result))
    require(binding(registration_path) == descriptor, "RegistrationChangedDuringRun")
    return result


def admit_counter(value: Any) -> dict[str, Any]:
    counter = closed(value, {"schema", "command", "implementation", "vocabulary", "tokenizer", "mode"})
    require(counter["schema"] == "cigar.retrieval-external-counter.v1" and counter["mode"] == "ordinary"
            and counter["tokenizer"] == "o200k_base.tiktoken-rs-0.12.0.ordinary", "RegisteredOrdinaryCounterRequired")
    command = counter["command"]
    require(type(command) is list and 0 < len(command) <= 64
            and all(type(argument) is str and "\0" not in argument and len(argument) <= 4096 for argument in command),
            "CounterCommandBound")
    require(type(counter["implementation"]) is list and 0 < len(counter["implementation"]) <= 64,
            "CounterImplementationBound")
    files = [check_binding(record) for record in counter["implementation"]]
    check_binding(counter["vocabulary"])
    require(Path(command[0]) in files, "CounterExecutableBinding")
    return counter


def export(registration_path: Path, run_directory: Path, output: Path) -> dict[str, Any]:
    """Replay raw successful cells and run the registered exact token counter.

    Runtime-separated streams can feed the independently supplied label scorer;
    they must never be pooled as additional independent tasks.
    """
    descriptor = binding(registration_path)
    registration, workload = read_registration(descriptor)
    from durable_update_ownership import control_encoded, run_actor, validate_birth, validate_status
    from retrieval_observation_evidence import verify_result
    counter = admit_counter(registration["external_counter"])
    run_result = decode((run_directory / "result.json").read_bytes())
    if registration["schema"] == "cigar.retrieval-registration.v2":
        require(run_result.get("schema") == "cigar.retrieval-run.v2"
                and run_result.get("phase") == "baseline-only"
                and run_result.get("methods") == list(BASELINE_METHODS), "OriginalBaselineRunRequired")
    require(run_result["registration"] == descriptor and len(run_result["attempts"]) == len(registration["cells"]),
            "OriginalRunRegistrationRequired")
    require(output.is_absolute() and not output.exists() and output.parent.resolve(strict=True) == output.parent,
            "FreshExportDirectory")
    output.mkdir(mode=0o700)
    streams = {runtime: (output / f"observations-{runtime}.jsonl").open("xb") for runtime in ("python", "node")}
    proofs = []
    try:
        for index, cell in enumerate(registration["cells"]):
            reference = run_result["attempts"][index]
            attempt = decode(check_binding(reference["attempt"]).read_bytes())
            require(attempt["index"] == index and encoded(attempt["cell"]) == encoded(cell), "OriginalCellAttemptRequired")
            for record in attempt["artifacts"]:
                check_binding(record)
            directory = run_directory / f"cell-{index:06d}"
            ownership = attempt["ownership"]
            birth = validate_birth(decode((directory / "guardian-birth.json").read_bytes()),
                                   ownership["supervisor_pid"],
                                   hashlib.sha256(control_encoded({"command": attempt["command"]})).hexdigest())
            terminal = validate_status(decode((directory / "guardian-terminal.json").read_bytes()), birth)
            raw_body = (directory / "raw.json").read_bytes()
            raw: dict[str, Any]
            if not raw_body and terminal["returncode"] != 0:
                raw = {"schema": "cigar.retrieval-cell.v1", "observation": None,
                       "primary_error": {"class": "MissingCompleteActorFrame", "code": "execution-error"},
                       "cleanup_error": None, "release_qualified": False}
            else:
                raw = decode(raw_body)
            closed(raw, {"schema", "observation", "primary_error", "cleanup_error", "release_qualified"})
            require(raw["schema"] == "cigar.retrieval-cell.v1", "RawCellSchema")
            row = {"task": cell["task"], "budget": cell["budget"], "method": cell["method"],
                   "status": "error", "selected_ids": [], "rendered_tokens": 0, "error_code": "execution-error"}
            if raw["primary_error"] is None and raw["cleanup_error"] is None:
                require(terminal["returncode"] == 0 and ownership["cleanup_complete"] is True,
                        "SuccessfulOriginalTerminalRequired")
                observation = raw["observation"]
                task = next(task for task in workload["tasks"] if task["id"] == cell["task"])
                require(observation["method"] == cell["method"] and observation["task"] == cell["task"]
                        and type(observation["budget"]) is int and observation["budget"] == cell["budget"],
                        "OriginalObservationCellRequired")
                journal_path = directory / "artifacts" / "events.jsonl"
                require(journal_path.stat().st_size <= BOUNDS["event_journal_bytes"], "EventJournalBound")
                trial_rows = []
                last_success = None
                with journal_path.open("rb") as journal:
                    for line in journal:
                        require(len(line) <= BOUNDS["event_row_bytes"], "EventRowBound")
                        event = decode(line)
                        if event.get("stage") == "compile-return":
                            trial_rows.append({key: value for key, value in event.items()
                                               if key not in {"stage", "request", "result"}})
                            if event["status"] == "ok":
                                last_success = event["result"]
                require(encoded(trial_rows) == encoded(observation["trials"])
                        and encoded(last_success) == encoded(observation["result"]), "OriginalCompileJournalRequired")
                require(observation["result"]["snapshot"]["tokenizer"] == counter["tokenizer"],
                        "RegisteredTokenizerRequired")
                counter_directory = output / f"counter-{index:06d}"
                counter_directory.mkdir(mode=0o700)
                payload = encoded({"schema": "cigar.retrieval-token-request.v1", "mode": "ordinary",
                                   "text": observation["result"]["rendered"], "vocabulary": counter["vocabulary"]})
                require(len(payload) <= 4 * 1024**2, "CounterInputBound")
                publish(counter_directory / "counter-request.json", payload)
                ownership = run_actor(counter["command"], payload, counter_directory, timeout=30,
                                      stdout_limit=65536, stderr_limit=65536)
                require(ownership["actor_returncode"] == 0 and ownership["cleanup_complete"] is True,
                        "CounterOriginalTerminalRequired")
                response = closed(decode((counter_directory / "raw.json").read_bytes()), {"schema", "tokens", "tokenizer"})
                require(response["schema"] == "cigar.retrieval-token-response.v1"
                        and response["tokenizer"] == counter["tokenizer"], "CounterResponseRequired")
                proof = verify_result(workload, task, observation["result"], cell["budget"],
                                      lambda _: response["tokens"])
                row.update(status="ok", selected_ids=proof["selected_ids"],
                           rendered_tokens=proof["independent_rendered_tokens"], error_code=None)
                proofs.append({"index": index, "proof": proof, "counter_ownership": ownership,
                               "counter_request_sha256": hashlib.sha256(payload).hexdigest()})
            else:
                error = raw["primary_error"] or raw["cleanup_error"]
                code = error.get("code") or "execution-error"
                row["error_code"] = re.sub(r"[^a-z0-9-]", "-", code.lower()).strip("-") or "execution-error"
                if code in {"RequiredUnavailable", "BudgetUnsatisfiable"}:
                    row["status"] = "refused"
            streams[cell["runtime"]].write(encoded(row))
    finally:
        for stream in streams.values():
            stream.close()
    result = {"schema": "cigar.retrieval-export.v1", "registration": descriptor, "proofs": proofs,
              "release_qualified": False, "label_review": "external-pending", "native_tokenizer_parity": "pending"}
    if registration["schema"] == "cigar.retrieval-registration.v2":
        result.update(schema="cigar.retrieval-export.v2", phase="baseline-only", methods=list(BASELINE_METHODS),
                      coverage_review="pending", power_review="pending", candidate_comparison=False)
    publish(output / "result.json", encoded(result))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="operation", required=True)
    prepare = commands.add_parser("freeze", allow_abbrev=False)
    prepare.add_argument("--workload", type=Path, required=True)
    prepare.add_argument("--treatments", type=Path, required=True)
    prepare.add_argument("--counter", type=Path)
    prepare.add_argument("--seed", type=int, required=True)
    prepare.add_argument("--output", type=Path, required=True)
    prepare.add_argument("--baseline-only", action="store_true",
                         help="freeze released default/hook and flat control only; no candidate SDK or scores")
    execute = commands.add_parser("run", allow_abbrev=False)
    execute.add_argument("--registration", type=Path, required=True)
    execute.add_argument("--output", type=Path, required=True)
    replay = commands.add_parser("export", allow_abbrev=False)
    replay.add_argument("--registration", type=Path, required=True)
    replay.add_argument("--run-directory", type=Path, required=True)
    replay.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.operation == "freeze":
        treatments = decode(check_binding(binding(arguments.treatments)).read_bytes())
        counter = None if arguments.counter is None else admit_counter(decode(
            check_binding(binding(arguments.counter)).read_bytes()))
        result = freeze(arguments.workload, treatments, arguments.output, arguments.seed, counter,
                        baseline_only=arguments.baseline_only)
        summary = {"schema": result["schema"], "cells": len(result["cells"]), "release_qualified": False}
    elif arguments.operation == "run":
        result = run(arguments.registration, arguments.output)
        summary = {"schema": result["schema"], "attempts": len(result["attempts"]), "release_qualified": False}
    else:
        result = export(arguments.registration, arguments.run_directory, arguments.output)
        summary = {"schema": result["schema"], "proofs": len(result["proofs"]), "release_qualified": False}
    sys.stdout.buffer.write(encoded(summary))


if __name__ == "__main__":
    main()
