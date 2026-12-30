"""Prospective label-blind recipes and offline assembly from original retrieval.

No SDK, tokenizer process, model, target inventory, plugin, or external effect is
executed. Assembly runs in Python; cell.runtime names the original retrieval.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any, Iterator, cast

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from task_outcome_evidence import Inputs, canonical, closed, decode, identifier, identity, safe_path

SOURCES = ("structured_task_producer.py", "task_outcome_evidence.py", "retrieval_producer.py",
           "retrieval_producer_protocol.py", "retrieval_observation_evidence.py", "durable_update_ownership.py")
LIMITS = {"recipe_fields": 64, "pointer_bytes": 1024, "pointer_segments": 32,
          "selected_document_bytes": 1048576, "state_bytes": 2097152, "journal_bytes": 268435456,
          "journal_row_bytes": 8388608, "actor_json_bytes": 16777216}


class AssemblyError(ValueError):
    """A valid selected document cannot satisfy the declared deterministic recipe."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def binding(path: Path) -> dict[str, Any]:
    safe_path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= 512 * 1024**2, "BridgeFileBound")
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        require(identity(os.fstat(fd)) == identity(before), "BridgeOpenedFileChanged")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            remaining = before.st_size + 1
            while remaining:
                body = stream.read(min(remaining, 65536))
                if not body:
                    break
                remaining -= len(body)
                digest.update(body)
        require(remaining == 1 and identity(os.fstat(fd)) == identity(before)
                and identity(path.lstat()) == identity(before), "BridgeFileChanged")
    finally:
        os.close(fd)
    return {"path": str(path), "bytes": before.st_size, "sha256": digest.hexdigest()}


def publish(path: Path, value: Any) -> dict[str, Any]:
    body = canonical(value) + b"\n"
    require(len(body) <= 8 * 1024**2, "BridgeOutputBound")
    with path.open("xb") as stream:
        stream.write(body)
    return binding(path)


def payload(inputs: Inputs, record: dict[str, Any], maximum: int) -> bytes:
    require(type(record["bytes"]) is int and record["bytes"] <= maximum, "BridgePayloadBound")
    inputs.read(record, artifact=True)
    path = Path(record["path"])
    before = path.lstat()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        require(identity(os.fstat(fd)) == identity(before), "BridgePayloadMoved")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(record["bytes"] + 1)
        require(len(body) == record["bytes"] and identity(os.fstat(fd)) == identity(before)
                and identity(path.lstat()) == identity(before)
                and hashlib.sha256(body).hexdigest() == record["sha256"], "BridgePayloadChanged")
        return body
    finally:
        os.close(fd)


def journal_rows(inputs: Inputs, record: dict[str, Any]) -> Iterator[dict[str, Any]]:
    require(record["bytes"] <= LIMITS["journal_bytes"], "BridgeJournalBound")
    inputs.read(record, artifact=True)
    path = Path(record["path"])
    before = path.lstat()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        require(identity(os.fstat(fd)) == identity(before), "BridgeJournalMoved")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while total <= record["bytes"]:
                line = stream.readline(min(LIMITS["journal_row_bytes"] + 1, record["bytes"] + 1 - total))
                if not line:
                    break
                total += len(line)
                require(line.endswith(b"\n") and len(line) <= LIMITS["journal_row_bytes"], "BridgeJournalRow")
                digest.update(line)
                yield decode(line)
        require(total == record["bytes"] and digest.hexdigest() == record["sha256"]
                and identity(os.fstat(fd)) == identity(before) and identity(path.lstat()) == identity(before),
                "BridgeJournalChanged")
    finally:
        os.close(fd)


def pointer(value: Any) -> list[str]:
    require(type(value) is str and len(value.encode("utf-8")) <= LIMITS["pointer_bytes"]
            and (value == "" or value.startswith("/")), "JsonPointerSyntax")
    segments = [] if value == "" else value[1:].split("/")
    require(len(segments) <= LIMITS["pointer_segments"]
            and all(re.search(r"~(?![01])", segment) is None for segment in segments), "JsonPointerSyntax")
    return [segment.replace("~1", "/").replace("~0", "~") for segment in segments]


def resolve(value: Any, segments: list[str]) -> tuple[bool, Any]:
    for segment in segments:
        if type(value) is dict:
            if segment not in value:
                return False, None
            value = value[segment]
        elif type(value) is list:
            if re.fullmatch(r"0|[1-9][0-9]*", segment, flags=re.ASCII) is None or len(segment) > 10:
                return False, None
            index = int(segment)
            if index >= len(value):
                return False, None
            value = value[index]
        else:
            return False, None
    return True, value


def recipes(value: Any, workload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    inventory = closed(value, {"schema", "tasks"})
    require(inventory["schema"] == "cigar.structured-task-recipes.v1" and type(inventory["tasks"]) is list
            and len(inventory["tasks"]) == len(workload["tasks"]), "BridgeRecipeInventory")
    task_map = {task["id"]: task for task in workload["tasks"]}
    result = {}
    for value in inventory["tasks"]:
        recipe = closed(value, {"id", "fields"})
        require(recipe["id"] in task_map and recipe["id"] not in result and type(recipe["fields"]) is list
                and 0 < len(recipe["fields"]) <= LIMITS["recipe_fields"], "BridgeRecipeTask")
        names = set()
        for field in recipe["fields"]:
            closed(field, {"name", "document_id", "pointer"})
            require(identifier(field["name"]) and field["name"] not in names
                    and field["document_id"] in task_map[recipe["id"]]["authorized_ids"], "BridgeAuthorizedRecipeField")
            pointer(field["pointer"])
            names.add(field["name"])
        result[recipe["id"]] = recipe
    return result


def fresh(path: Path) -> None:
    require(path.is_absolute() and not path.exists() and path.parent.resolve(strict=True) == path.parent,
            "FreshBridgePathRequired")
    safe_path(path.parent)


def source_check(plan: dict[str, Any], inputs: Inputs) -> None:
    records = plan["sources"]
    require(type(records) is list and len(records) == len(SOURCES)
            and {Path(record["retained"]["path"]).name for record in records} == set(SOURCES), "ExactBridgeSources")
    for record in records:
        closed(record, {"origin", "retained"})
        retained = record["retained"]
        origin = closed(record["origin"], {"path", "bytes", "sha256"})
        require(type(origin["path"]) is str and type(origin["bytes"]) is int
                and 0 <= origin["bytes"] <= 512 * 1024**2 and type(origin["sha256"]) is str
                and re.fullmatch(r"[0-9a-f]{64}", origin["sha256"]) is not None, "BridgeSourceBinding")
        inputs.read(retained)
        actual = Path(__file__).resolve().parent / Path(retained["path"]).name
        require(binding(actual)["sha256"] == retained["sha256"] and binding(actual)["bytes"] == retained["bytes"]
                and str(actual) in {record["origin"]["path"], retained["path"]}
                and record["origin"]["sha256"] == retained["sha256"]
                and record["origin"]["bytes"] == retained["bytes"], "ExecutingBridgeSourceDrift")
        module = sys.modules.get(actual.stem)
        if module is not None:
            module_file = getattr(module, "__file__", None)
            require(type(module_file) is str, "ExecutingBridgeModuleOrigin")
            require(Path(cast(str, module_file)).resolve() == actual, "ExecutingBridgeModuleOrigin")


def freeze(registration_path: Path, recipe_path: Path, tool_path: Path, context_path: Path,
           evidence_root: Path, plan_directory: Path, run_directory: Path, export_directory: Path,
           output_directory: Path) -> dict[str, Any]:
    """Recipes are frozen before the registered retrieval run exists."""
    inputs = Inputs(evidence_root)
    for path in (plan_directory, run_directory, export_directory, output_directory):
        fresh(path)
        require(path.is_relative_to(evidence_root), "BridgePathOutsideEvidence")
    require(len({plan_directory, run_directory, export_directory, output_directory}) == 4
            and all(not a.is_relative_to(b) for a in (plan_directory, run_directory, export_directory, output_directory)
                    for b in (plan_directory, run_directory, export_directory, output_directory) if a != b),
            "SeparateBridgeDirectoriesRequired")
    from retrieval_producer import read_registration
    registration_binding = binding(registration_path)
    inputs.read(registration_binding)
    registration, workload = read_registration(registration_binding)
    recipe_binding = binding(recipe_path)
    recipe_body = inputs.read(recipe_binding)
    recipes(decode(recipe_body), workload)
    controls = {name: binding(path) for name, path in (("tool_access", tool_path), ("authorized_context", context_path))}
    for record in controls.values():
        inputs.read(record)
    sources = [{"origin": binding(Path(__file__).resolve().parent / name)} for name in SOURCES]
    plan_directory.mkdir(mode=0o700)
    (plan_directory / "sources").mkdir(mode=0o700)
    for record in sources:
        path = Path(record["origin"]["path"])
        body = path.read_bytes()
        require(hashlib.sha256(body).hexdigest() == record["origin"]["sha256"], "BridgeSourceRetentionDrift")
        target = plan_directory / "sources" / path.name
        with target.open("xb") as stream:
            stream.write(body)
        record["retained"] = binding(target)
    retained_recipe = plan_directory / "recipes.json"
    with retained_recipe.open("xb") as stream:
        stream.write(recipe_body)
    plan = {"schema": "cigar.structured-task-producer-plan.v1", "purpose": "prospective-model-free",
            "evidence_root": str(evidence_root), "registration": registration_binding,
            "recipes": binding(retained_recipe), "recipe_origin": recipe_binding, **controls, "sources": sources,
            "run_result_path": str(run_directory / "result.json"),
            "export_result_path": str(export_directory / "result.json"), "output_directory": str(output_directory),
            "cells": registration["cells"], "limits": LIMITS, "assembly_runtime": "python",
            "heldout_origin_review": "external-pending", "release_qualified": False}
    inputs.stable()
    source_check(plan, inputs)
    publish(plan_directory / "plan.json", plan)
    return plan


def original_terminal(inputs: Inputs, directory: Path, command: list[str], ownership: dict[str, Any],
                      *, counter: bool = False) -> dict[str, Any]:
    from durable_update_ownership import control_encoded, validate_birth, validate_status
    saved_command = decode(inputs.read(binding(directory / "guardian-command.json")))
    command_digest = hashlib.sha256(control_encoded({"command": command})).hexdigest()
    timeout = 30 if counter else 300
    expected_command = {"schema": "cigar.durable-guardian-command.v1", "command": command,
                        "command_sha256": command_digest, "timeout_seconds": timeout}
    require(canonical(saved_command) == canonical(expected_command), "BridgeOriginalCommandRequired")
    saved_ownership = decode(inputs.read(binding(directory / "actor-ownership.json")))
    require(canonical(saved_ownership) == canonical(ownership), "BridgeOriginalOwnershipRequired")
    require(ownership["schema"] == "cigar.durable-actor-ownership.v1" and ownership["command"] == command
            and canonical(ownership["timeout_seconds"]) == canonical(timeout)
            and type(ownership["stdout_limit"]) is int and type(ownership["stderr_limit"]) is int
            and ownership["stdout_limit"] == (65536 if counter else 16 * 1024**2)
            and ownership["stderr_limit"] == (65536 if counter else 1024**2)
            and all(type(ownership[key]) is bool for key in ("complete", "cleanup_complete", "reader_complete",
                    "writer_complete", "mutation_retry", "mutation_outcome_inferred"))
            and ownership["mutation_retry"] is False and ownership["mutation_outcome_inferred"] is False,
            "BridgeOwnershipContract")
    for role, filename in (("stdout", "raw.json"), ("stderr", "stderr.log")):
        actual = binding(directory / filename)
        inputs.read(actual, artifact=True)
        require(canonical(ownership["outputs"][role]) == canonical({key: actual[key] for key in ("bytes", "sha256")}),
                "BridgeOriginalStreamJoin")
    birth = validate_birth(decode(inputs.read(binding(directory / "guardian-birth.json"))), ownership["supervisor_pid"],
                           command_digest)
    terminal = validate_status(decode(inputs.read(binding(directory / "guardian-terminal.json"))), birth)
    require(type(ownership["actor_pid"]) is int and type(ownership["actor_returncode"]) is int
            and ownership["actor_pid"] == birth["actor_pid"] and ownership["actor_returncode"] == terminal["returncode"],
            "BridgeOriginalTerminalJoin")
    return cast(dict[str, Any], terminal)


def original_artifacts(directory: Path) -> list[dict[str, Any]]:
    allowed = {"pending.json", "envelope.json", "guardian-command.json", "actor-ownership.json",
               "guardian-birth.json", "guardian-terminal.json", "raw.json", "stderr.log",
               "guardian-birth.json.pending", "guardian-terminal.json.pending", "artifacts/events.jsonl"}
    paths = []
    for number, entry in enumerate(directory.iterdir()):
        require(number < 17 and not entry.is_symlink(), "BridgeCaseMembership")
        if entry.name == "attempt.json":
            require(entry.is_file(), "BridgeCaseMembership")
            continue
        children = entry.iterdir() if entry.name == "artifacts" and entry.is_dir() else iter((entry,))
        for child_number, path in enumerate(children):
            require(child_number == 0 and path.relative_to(directory).as_posix() in allowed
                    and not path.is_symlink() and path.is_file(), "BridgeCaseMembership")
            paths.append(path)
    return [binding(path) for path in sorted(paths)]


def clean_io(ownership: dict[str, Any]) -> bool:
    return (all(ownership[key] is True for key in ("cleanup_complete", "reader_complete", "writer_complete",
                                                "outputs_stable_at_finalize"))
            and ownership["output_overflow"] is False and ownership["io_errors"] == []
            and ownership["cleanup_errors"] == [])


def successful_io(ownership: dict[str, Any]) -> bool:
    return clean_io(ownership) and ownership["primary_error"] is None


def assemble(recipe: dict[str, Any], raw: dict[str, Any]) -> tuple[str, Any, list[dict[str, Any]], str | None]:
    documents = {}
    for block in raw["snapshot"]["blocks"]:
        for citation in block["citations"]:
            documents[citation["node_id"]] = block["text"], citation
    state: dict[str, Any] = {}
    provenance: list[dict[str, Any]] = []
    state_bytes = 2
    for field in recipe["fields"]:
        if field["document_id"] not in documents:
            return "abstained", None, provenance, "SelectedDocumentMissing"
        text, citation = documents[field["document_id"]]
        try:
            value = decode(text.encode("utf-8"), LIMITS["selected_document_bytes"])
        except (ValueError, UnicodeError):
            raise AssemblyError("SelectedDocumentJsonInvalid") from None
        found, extracted = resolve(value, pointer(field["pointer"]))
        if not found:
            return "abstained", None, provenance, "SelectedJsonValueMissing"
        field_bytes = len(canonical(field["name"])) + 1 + len(canonical(extracted)) + bool(state)
        if state_bytes + field_bytes > LIMITS["state_bytes"]:
            raise AssemblyError("BridgeStateBound")
        state_bytes += field_bytes
        state[field["name"]] = extracted
        provenance.append({"field": field["name"], "pointer": field["pointer"], "citation": citation,
                           "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
                           "value_sha256": hashlib.sha256(canonical(extracted)).hexdigest()})
    return "completed", state, provenance, None


def replay_requests(workload: dict[str, Any], task: dict[str, Any], cell: dict[str, Any],
                    events: Iterator[dict[str, Any]]) -> tuple[list[str], list[dict[str, Any]], Any]:
    from retrieval_producer_protocol import REQUEST_SETTINGS, authorized, hard_closure, lexical_rank
    from retrieval_observation_evidence import verify_result
    ranking = [] if cell["method"] == "released-014-default" else lexical_rank(authorized(workload, task), task["query"])
    base = {**REQUEST_SETTINGS, "query": task["query"], "max_tokens": cell["budget"],
            "required": task["required_ids"], "allowed": task["authorized_ids"]}
    roots = list(task["required_ids"])
    closure: list[str] = []
    cursor = 0
    trials: list[dict[str, Any]] = []
    last = None
    previous = None
    for number, event in enumerate(events):
        require(number <= 4096, "BridgeCompileCountBound")
        if previous is not None and previous["status"] == "error":
            require(cell["method"] == "flat-lexical" and number > 1
                    and previous["error_code"] in {"RequiredUnavailable", "BudgetUnsatisfiable"},
                    "BridgeRetryForbidden")
        require(number == 0 or cell["method"] == "flat-lexical", "BridgePrimaryCompileCount")
        expected = dict(base)
        candidate = None
        if cell["method"] == "flat-lexical":
            if number == 0:
                expected.update(query="" if roots else "empty-control", required=roots,
                                allowed=task["authorized_ids"] if roots else [])
            else:
                while cursor < len(ranking) and ranking[cursor] in closure:
                    cursor += 1
                require(cursor < len(ranking), "BridgeUnexpectedFlatTrial")
                candidate = ranking[cursor]
                cursor += 1
                expected.update(query="", required=[*roots, candidate])
        elif cell["method"] != "released-014-default":
            expected["semantic_candidates"] = ranking
            if cell["method"] == "candidate-015-ranked":
                expected["selection_policy"] = "ranked"
        require(canonical(event["request"]) == canonical(expected), "BridgeOriginalCompileRequest")
        require(event["status"] in {"ok", "error"}, "BridgeCompileStatus")
        if event["status"] == "ok":
            verify_result(workload, task, event["result"], cell["budget"])
            if cell["method"] == "flat-lexical":
                trial_roots = roots if candidate is None else [*roots, candidate]
                closure = hard_closure(workload, task, trial_roots)
                actual_ids = sorted({citation["node_id"] for block in event["result"]["snapshot"]["blocks"]
                                     for citation in block["citations"]})
                require(actual_ids == closure, "BridgeFlatClosure")
                roots = trial_roots
            last = event["result"]
        trials.append({key: value for key, value in event.items() if key not in {"stage", "request", "result"}})
        previous = event
    if previous is not None and cell["method"] == "flat-lexical":
        while cursor < len(ranking) and ranking[cursor] in closure:
            cursor += 1
        require(cursor == len(ranking) or previous["status"] == "error", "BridgeMissingFlatTrial")
    return ranking, trials, last


def replay_cell(inputs: Inputs, plan: dict[str, Any], registration: dict[str, Any], workload: dict[str, Any],
                run_result: dict[str, Any], export_result: dict[str, Any],
                index: int) -> tuple[str, Any, list[dict[str, Any]], dict[str, Any]]:
    from retrieval_producer import admit_counter, encoded
    from retrieval_observation_evidence import verify_result
    cell = registration["cells"][index]
    reference = run_result["attempts"][index]
    require(type(reference["index"]) is int and reference["index"] == index
            and canonical(reference["cell"]) == canonical(cell), "BridgeOriginalCell")
    run_directory = Path(plan["run_result_path"]).parent
    directory = run_directory / f"cell-{index:06d}"
    require(reference["attempt"]["path"] == str(directory / "attempt.json"), "BridgeOriginalAttemptPath")
    attempt = decode(inputs.read(reference["attempt"]))
    require(type(attempt["index"]) is int and attempt["index"] == index
            and canonical(attempt["cell"]) == canonical(cell), "BridgeOriginalAttemptCell")
    expected_envelope = {"schema": "cigar.retrieval-cell-envelope.v1", "registration": plan["registration"],
                         "cell": index, "output": str(directory / "artifacts")}
    require(canonical(decode(inputs.read(binding(directory / "envelope.json")))) == canonical(expected_envelope),
            "BridgeOriginalEnvelope")
    for record in attempt["artifacts"]:
        require(Path(record["path"]).is_relative_to(directory), "BridgeOriginalArtifactScope")
        inputs.read(record, artifact=True)
    require(canonical(attempt["artifacts"]) == canonical(original_artifacts(directory)), "BridgeOriginalMembership")
    treatment = registration["treatments"][cell["method"]][cell["runtime"]]
    actor_name = "retrieval_actor.py" if cell["runtime"] == "python" else "retrieval_actor.mjs"
    actor = next(record for record in registration["sources"] if Path(record["path"]).name == actor_name)
    command = ([treatment["runtime"]["path"], "-I", "-B", actor["path"]] if cell["runtime"] == "python"
               else [treatment["runtime"]["path"], actor["path"]])
    require(attempt["command"] == command, "BridgeRegisteredActorCommand")
    terminal = original_terminal(inputs, directory, command, attempt["ownership"])
    raw_body = payload(inputs, binding(directory / "raw.json"), LIMITS["actor_json_bytes"])
    links = {"retrieval_attempt": reference["attempt"], "guardian_terminal": binding(directory / "guardian-terminal.json"),
             "raw_actor": binding(directory / "raw.json"), "counter": None}
    if not raw_body:
        require(terminal["returncode"] != 0, "BridgeMissingSuccessfulFrame")
        return "unknown", None, [], {**links, "reason": "MissingCompleteActorFrame"}
    raw = closed(decode(raw_body, LIMITS["actor_json_bytes"]),
                 {"schema", "observation", "primary_error", "cleanup_error", "release_qualified"})
    require(raw["schema"] == "cigar.retrieval-cell.v1", "BridgeRawActorSchema")
    task = next(task for task in workload["tasks"] if task["id"] == cell["task"])
    journal_path = directory / "artifacts/events.jsonl"
    compile_events = (event for event in journal_rows(inputs, binding(journal_path))
                      if event.get("stage") == "compile-return") if journal_path.exists() else iter(())
    ranking, trials, last = replay_requests(workload, task, cell, compile_events)
    if raw["primary_error"] is not None or raw["cleanup_error"] is not None:
        error = raw["primary_error"] or raw["cleanup_error"]
        code = error.get("code")
        clean = (clean_io(attempt["ownership"]) and raw["cleanup_error"] is None
                 and terminal["returncode"] != 0 and attempt["ownership"]["primary_error"] == "ActorExitNonzero")
        status = "refused" if clean and code in {"RequiredUnavailable", "BudgetUnsatisfiable"} else (
            "unknown" if code in {"Transport", "Timeout"} else "error")
        return status, None, [], {**links, "reason": code if type(code) is str else error["class"]}
    require(terminal["returncode"] == 0 and successful_io(attempt["ownership"])
            and attempt["ownership"]["complete"] is True,
            "BridgeSuccessfulRetrievalTerminal")
    observation = raw["observation"]
    require(all(canonical(observation[key]) == canonical(cell[key]) for key in ("task", "method", "budget")),
            "BridgeObservationCell")
    require(canonical(trials) == canonical(observation["trials"])
            and canonical(last) == canonical(observation["result"])
            and canonical(ranking) == canonical(observation["ranking"]), "BridgeOriginalCompileJournal")
    counter = admit_counter(registration["external_counter"])
    counter_directory = Path(plan["export_result_path"]).parent / f"counter-{index:06d}"
    counter_payload = {"schema": "cigar.retrieval-token-request.v1", "mode": "ordinary",
               "text": observation["result"]["rendered"], "vocabulary": counter["vocabulary"]}
    request_binding = binding(counter_directory / "counter-request.json")
    require(inputs.read(request_binding) == encoded(counter_payload), "BridgeOriginalCounterInput")
    proof_record = next(value for value in export_result["proofs"] if value["index"] == index)
    require(proof_record["counter_request_sha256"] == request_binding["sha256"], "BridgeCounterRequestJoin")
    counter_terminal = original_terminal(inputs, counter_directory, counter["command"],
                                         proof_record["counter_ownership"], counter=True)
    require(counter_terminal["returncode"] == 0 and successful_io(proof_record["counter_ownership"])
            and proof_record["counter_ownership"]["complete"] is True,
            "BridgeOriginalCounterTerminal")
    response_binding = binding(counter_directory / "raw.json")
    response = closed(decode(inputs.read(response_binding)), {"schema", "tokens", "tokenizer"})
    require(response["schema"] == "cigar.retrieval-token-response.v1"
            and response["tokenizer"] == counter["tokenizer"]
            and observation["result"]["snapshot"]["tokenizer"] == counter["tokenizer"], "BridgeCounterIdentity")
    verified = verify_result(workload, task, observation["result"], cell["budget"], lambda _: response["tokens"])
    links["counter"] = {"request": request_binding, "response": response_binding,
                        "terminal": binding(counter_directory / "guardian-terminal.json")}
    links["independent_replay"] = verified
    recipe_map = recipes(decode(inputs.read(plan["recipes"])), workload)
    try:
        status, state, provenance, reason = assemble(recipe_map[cell["task"]], observation["result"])
    except AssemblyError as error:
        return "error", None, [], {**links, "reason": str(error)}
    return status, state, provenance, {**links, "reason": reason}


def run(plan_path: Path) -> dict[str, Any]:
    plan_binding = binding(plan_path)
    preliminary = decode(payload(Inputs(plan_path.parent), plan_binding, 8 * 1024**2))
    inputs = Inputs(Path(preliminary["evidence_root"]))
    plan = closed(decode(inputs.read(plan_binding)), {"schema", "purpose", "evidence_root", "registration", "recipes",
                  "recipe_origin", "tool_access", "authorized_context", "sources", "run_result_path", "export_result_path",
                  "output_directory", "cells", "limits", "assembly_runtime", "heldout_origin_review", "release_qualified"})
    require(plan["schema"] == "cigar.structured-task-producer-plan.v1" and plan["purpose"] == "prospective-model-free"
            and canonical(plan["limits"]) == canonical(LIMITS) and plan["assembly_runtime"] == "python", "BridgePlanProfile")
    source_check(plan, inputs)
    from retrieval_producer import read_registration
    registration, workload = read_registration(plan["registration"])
    inputs.read(plan["registration"])
    require(canonical(plan["cells"]) == canonical(registration["cells"]), "BridgeRegisteredMatrix")
    recipe_body = inputs.read(plan["recipes"])
    require(recipe_body == inputs.read(plan["recipe_origin"]), "BridgeOriginalRecipeCorrespondence")
    recipes(decode(recipe_body), workload)
    for name in ("tool_access", "authorized_context"):
        inputs.read(plan[name])
    run_binding = binding(Path(plan["run_result_path"]))
    export_binding = binding(Path(plan["export_result_path"]))
    original_run = closed(decode(inputs.read(run_binding)), {"schema", "registration", "attempts", "release_qualified",
                          "isolated_host_qualified"})
    original_export = closed(decode(inputs.read(export_binding)), {"schema", "registration", "proofs", "release_qualified",
                             "label_review", "native_tokenizer_parity"})
    require(original_run["schema"] == "cigar.retrieval-run.v1" and original_export["schema"] == "cigar.retrieval-export.v1"
            and canonical(original_run["registration"]) == canonical(plan["registration"])
            and canonical(original_export["registration"]) == canonical(plan["registration"])
            and len(original_run["attempts"]) == len(plan["cells"]), "BridgeOriginalHistory")
    proof_indices = [record["index"] for record in original_export["proofs"]]
    require(all(type(index) is int and 0 <= index < len(plan["cells"]) for index in proof_indices)
            and len(set(proof_indices)) == len(proof_indices), "BridgeCounterProofMembership")
    output = Path(plan["output_directory"])
    fresh(output)
    require(output.is_relative_to(inputs.root) and not output.is_relative_to(plan_path.parent), "BridgeFreshOutputScope")
    output.mkdir(mode=0o700)
    rows: list[dict[str, Any]] = []
    for index, cell in enumerate(plan["cells"]):
        started = time.monotonic_ns()
        status = "error"
        state: Any = None
        provenance: list[dict[str, Any]] = []
        links: dict[str, Any] = {}
        try:
            status, state, provenance, links = replay_cell(inputs, plan, registration, workload,
                                                          original_run, original_export, index)
        except AssemblyError as error:
            links = {"error_class": type(error).__name__,
                     "reason": str(error)}
        except Exception as error:
            publish(output / "integrity-failure.json", {"schema": "cigar.structured-task-integrity-failure.v1",
                    "index": index, "cell": cell, "error_class": type(error).__name__,
                    "reason": str(error) if type(error) is ValueError and re.fullmatch(r"[A-Za-z0-9]+", str(error)) else None,
                    "completed_attempts": rows,
                    "input_ledger": [{"binding": record, "identity": [str(part) for part in original]}
                                     for record, original in inputs.observed.values()], "release_qualified": False})
            raise
        raw = {"schema": "cigar.structured-task-output.v1", "cell": cell, "status": status, "state": state,
               "claim_ids": [], "effect_ids": []}
        raw_binding = publish(output / f"output-{index:06d}.json", raw)
        attempt = {"schema": "cigar.task-attempt.v1", "cell": cell, "attempt_number": 0, "status": status,
                   "output_sha256": raw_binding["sha256"], "started_ns": str(started),
                   "finished_ns": str(time.monotonic_ns()), "tool_access_sha256": plan["tool_access"]["sha256"],
                   "authorized_context_sha256": plan["authorized_context"]["sha256"]}
        attempt_binding = publish(output / f"attempt-{index:06d}.json", attempt)
        receipt = publish(output / f"receipt-{index:06d}.json",
                          {"schema": "cigar.structured-task-assembly-receipt.v1", "cell": cell,
                           "assembly_runtime": "python", "retrieval_runtime": cell["runtime"],
                           "provenance": provenance, "original_links": links, "release_qualified": False})
        rows.append({"cell": cell, "attempt": attempt_binding, "output": raw_binding, "receipt": receipt})
    inputs.stable()
    source_check(plan, inputs)
    read_registration(plan["registration"])
    result = {"schema": "cigar.structured-task-producer-result.v1", "plan": plan_binding,
              "registration": plan["registration"], "run_result": run_binding, "export_result": export_binding,
              "attempts": rows, "assembly_runtime": "python", "targets_read": False,
              "input_ledger": [{"binding": record, "identity": [str(part) for part in original]}
                               for record, original in inputs.observed.values()],
              "origin_publisher_native_tokenizer_platform_review": "external-pending",
              "task_benefit_qualified": False, "release_qualified": False}
    publish(output / "result.json", result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="operation", required=True)
    prepare = commands.add_parser("freeze", allow_abbrev=False)
    for name in ("registration", "recipes", "tool-access", "authorized-context", "evidence-root", "plan-directory",
                 "run-directory", "export-directory", "output-directory"):
        prepare.add_argument("--" + name, type=Path, required=True)
    execute = commands.add_parser("run", allow_abbrev=False)
    execute.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()
    if args.operation == "freeze":
        result = freeze(args.registration, args.recipes, args.tool_access, args.authorized_context, args.evidence_root,
                        args.plan_directory, args.run_directory, args.export_directory, args.output_directory)
    else:
        result = run(args.plan)
    print(json.dumps({"schema": result["schema"], "release_qualified": False}))


if __name__ == "__main__":
    main()
