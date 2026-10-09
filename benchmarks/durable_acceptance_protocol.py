"""File-bound actor admission and copied-store accounting, without SDK imports."""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, cast

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from durable_acceptance import MAX_CONFIG, binding, canonical, decode, strict_binding, strict_record, verify_registration
from durable_acceptance_fixture import encoded, expected_state, intents, recipe
from durable_logical_write_evidence import Copy, Ledger, copy_binding, load_copy
from durable_update_snapshot import snapshot
from store_state_evidence import MAX_BYTES, file_identity


def registered_case(path: str, expected_binding: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    if type(path) is not str or type(expected_binding) is not dict:
        raise ValueError("RegisteredCaseFieldsRequired")
    strict_binding(expected_binding)
    config_path = canonical(Path(path))
    if binding(config_path) != expected_binding:
        raise ValueError("ActorCaseBindingMismatch")
    manifest = verify_registration(config_path.parent.parent)
    if not any(record["config"] == expected_binding for record in manifest["cases"]):
        raise ValueError("ActorCaseNotRegistered")
    return decode(config_path.read_bytes()), manifest


def admit(envelope: dict[str, Any]) -> dict[str, Any]:
    bound_study = envelope.get("schema") == "cigar.acceptance-actor-envelope.v4"
    study = bound_study or envelope.get("schema") == "cigar.acceptance-actor-envelope.v3"
    controlled = study or envelope.get("schema") == "cigar.acceptance-actor-envelope.v2"
    keys = {"schema", "registered_case", "registered_case_binding", "output", "snapshot_python", "protocol_sha256"}
    strict_record(envelope, keys | ({"execution_registration"} if controlled else set()) | ({"study_resource_binding"} if bound_study else {"study_resource"} if study else set()), "ClosedActorEnvelopeRequired")
    if envelope["schema"] not in ("cigar.acceptance-actor-envelope.v1", "cigar.acceptance-actor-envelope.v2", "cigar.acceptance-actor-envelope.v3", "cigar.acceptance-actor-envelope.v4") or len(encoded(envelope)) > MAX_CONFIG:
        raise ValueError("CompactActorEnvelopeRequired")
    if any(type(envelope[key]) is not str for key in ("registered_case", "output", "snapshot_python", "protocol_sha256")):
        raise ValueError("ActorPathStringsRequired")
    config_path = canonical(Path(envelope["registered_case"]))
    config, manifest = registered_case(envelope["registered_case"], envelope["registered_case_binding"])
    if envelope["protocol_sha256"] != binding(Path(__file__).resolve())["sha256"]:
        raise ValueError("ActorProtocolIdentityMismatch")
    if str(Path(envelope["snapshot_python"]).resolve(strict=True)) != manifest["sdk_runtime_inventory"]["runtimes"]["python"]["resolved"]["path"]:
        raise ValueError("SnapshotInterpreterMismatch")
    output = Path(envelope["output"])
    execution = None
    if controlled:
        strict_binding(envelope["execution_registration"])
        if binding(Path(envelope["execution_registration"]["path"])) != envelope["execution_registration"]:
            raise ValueError("ActorExecutionRegistrationChanged")
        from durable_acceptance_controller import execution_case
        from durable_acceptance_controller import admit_execution
        admit_execution(Path(envelope["execution_registration"]["path"]), fresh_paths=False)
        execution = execution_case(Path(envelope["execution_registration"]["path"]), envelope["registered_case_binding"])
        if str(output) != execution["output"] or not output.is_dir() or output.is_symlink():
            raise ValueError("RegisteredControlledOutputRequired")
    elif output.exists() or output.is_symlink():
        raise ValueError("FreshActorOutputRequired")
    if not output.is_absolute() or output.parent.resolve(strict=True) != output.parent:
        raise ValueError("CanonicalActorOutputRequired")
    protected = [Path(__file__).resolve().parents[1], Path(manifest["inputs"][1]["path"]).parent.parent, config_path.parent.parent]
    protected.extend(Path(record[runtime]["root"]) for record in manifest["sdk_runtime_inventory"]["variants"].values() for runtime in ("python", "node"))
    if any(output.is_relative_to(root) for root in protected):
        raise ValueError("ActorOutputInsideProtectedInputs")
    value = recipe(config["documents"], config["workload"])
    admitted: dict[str, Any] = {"registered_case": envelope["registered_case"], "registered_case_binding": envelope["registered_case_binding"], "config": config, "recipe": value, "output": str(output), "snapshot_python": envelope["snapshot_python"], "protocol_sha256": envelope["protocol_sha256"]}
    if execution is not None:
        admitted.update(execution=execution, schedule_profile=execution["schedule_profile"], store_directory=execution["store_directory"])
    if study:
        from provider_study_resource import validate_bootstrap
        import time
        end = time.monotonic() + 5
        if bound_study:
            if config["runtime"] != "node":
                raise ValueError("BoundStudyNodeRuntimeRequired")
            from provider_study_ledger import read
            bootstrap_pin = envelope["study_resource_binding"]
            strict_binding(bootstrap_pin)
            if bootstrap_pin["path"] != str(output / "study-bootstrap.json"):
                raise ValueError("ExactStudyBootstrapPathRequired")
            bootstrap = read(bootstrap_pin, end)
            validate_bootstrap(bootstrap, envelope["execution_registration"], envelope["registered_case_binding"], "node", end)
            admitted["study_resource_binding"] = bootstrap_pin
        else:
            admitted["study_resource"] = validate_bootstrap(envelope["study_resource"], envelope["execution_registration"],
                envelope["registered_case_binding"], config["runtime"], end)
    return admitted


def mutation(value: dict[str, Any], domain: str, index: int) -> dict[str, Any]:
    if type(index) is not int or not 0 <= index < 38:
        raise ValueError("RegisteredMutationIndexRequired")
    intent = intents(value)[index]
    after = expected_state(value, domain, index + 1)["state"]
    docs = {doc["id"]: doc for doc in after["documents"]}
    provenance = next(source["provenance"] for source in after["sources"] if source["source"] == intent["source"])
    return {"intent": intent, "upserts": [docs[node] for node in intent["nodes"]], "replacement": [doc for doc in after["documents"] if doc["source"] == intent["source"]], "provenance": provenance}


def compact_context(context: dict[str, Any], documents: list[dict[str, Any]]) -> dict[str, Any]:
    blocks = context["context"]["snapshot"]["blocks"]
    expected = {doc["id"]: doc for doc in documents}
    if len(blocks) != len(expected):
        raise ValueError("RestrictedContextBlockCount")
    witnesses = []
    for block in blocks:
        if len(block["citations"]) != 1:
            raise ValueError("RestrictedCitationCount")
        node = block["citations"][0]["node_id"]
        if node not in expected or block["text"] != expected[node]["text"]:
            raise ValueError("RestrictedContextBytes")
        document = expected.pop(node)
        end_line = document["start_line"] + len(document["text"].splitlines()) - 1
        digest_document = {key: document[key] for key in ("id", "source", "text", "start_line")}
        digest = hashlib.sha256(b"cigar.document.v1\0" + json.dumps(digest_document, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        citation = block["citations"][0]
        if type(citation.get("start_line")) is not int or type(citation.get("end_line")) is not int:
            raise ValueError("PlainCitationLineIntegersRequired")
        if citation != {"node_id": node, "source": document["source"], "start_line": document["start_line"], "end_line": end_line, "document_digest": digest}:
            raise ValueError("RestrictedCitationEvidence")
        witnesses.append({"node_id": node, "text_sha256": hashlib.sha256(document["text"].encode()).hexdigest(), "citation": citation})
    return {"blocks": witnesses}


def validate_saved_capture(record: dict[str, Any], directory: Path, expected: dict[str, Any], sequence: int, journal_records: int) -> Copy:
    """Reopen owned copies, recheck exact saved helper/expectation/file evidence."""
    copied = directory / "broker.sqlite3"
    after = load_copy(copied, expected, closed_copy=True)
    decoder = record["decoder"]
    if record["status"] != "verified-development-evidence" or decoder["status"] != "verified-development-evidence" or decoder["expected_state_matches"] is not True or decoder["input_stable"] is not True:
        raise ValueError("VerifiedSnapshotBaselineRequired")
    if copy_binding(after.identity) != decoder["inputs"]["database"] or copy_binding(after.identity) != decoder["inputs_after"]["database"]:
        raise ValueError("SnapshotCopyIdentityMismatch")
    saved = decode((copied.parent / "result.json").read_bytes(), maximum=4 * 1024 * 1024)
    expectation_file = copied.parent / "expected.json"
    expectation_identity = copy_binding(file_identity(expectation_file, MAX_BYTES))
    if encoded(saved) != encoded(record) or record["copy_sha256"] != after.identity["sha256"] or type(record["copy_bytes"]) is not int or record["copy_bytes"] != after.identity["size"]:
        raise ValueError("SnapshotRecordFidelity")
    if encoded(decode(expectation_file.read_bytes(), maximum=4 * 1024 * 1024)) != encoded(expected) or expectation_identity != decoder["inputs"]["expected"] or expectation_identity != decoder["inputs_after"]["expected"]:
        raise ValueError("SnapshotExpectationIdentityMismatch")
    if after.sequence != sequence or after.anchor != sequence - journal_records:
        raise ValueError("SnapshotActualRetentionMismatch")
    if type(decoder["sequence"]) is not int or type(decoder["anchor_sequence"]) is not int or type(decoder["journal_records"]) is not int or (decoder["sequence"], decoder["anchor_sequence"], decoder["journal_records"]) != (sequence, sequence - journal_records, journal_records):
        raise ValueError("SnapshotActualRetentionMismatch")
    return after


def observe(request: dict[str, Any]) -> dict[str, Any]:
    if request.get("schema") == "cigar.acceptance-compact-verification.v1":
        return verify_compaction(request)
    if request.get("schema") == "cigar.acceptance-compact-control.v1":
        return compact_control(request)
    controlled = "execution_registration" in request
    strict_record(request, {"registered_case", "registered_case_binding", "output", "database", "label", "applied", "outcome", "reads_drained", "native_application_bytes"} | ({"execution_registration"} if controlled else set()), "ClosedObservationRequestRequired")
    if request["outcome"] != "ok" or request["reads_drained"] is not True:
        raise ValueError("UnresolvedActorWork")
    case, _ = registered_case(request["registered_case"], request["registered_case_binding"])
    value = recipe(case["documents"], case["workload"])
    if type(request["applied"]) is not int or not 0 <= request["applied"] <= 38:
        raise ValueError("ObservationIndexRequired")
    domain = case["domain"]
    label = request["label"]
    applied = request["applied"]
    execution = None
    if controlled:
        strict_binding(request["execution_registration"])
        if binding(Path(request["execution_registration"]["path"])) != request["execution_registration"]:
            raise ValueError("ObservationExecutionRegistrationChanged")
        from durable_acceptance_controller import execution_case
        execution = execution_case(Path(request["execution_registration"]["path"]), request["registered_case_binding"])
        if request["output"] != execution["output"]:
            raise ValueError("RegisteredControlledOutputRequired")
    expected_label = "seeded" if applied == 0 else f"ack-{applied:02d}"
    compact = execution is not None and execution["schedule_profile"] == "compact-copy-maintenance-resume.v4"
    maintenance_labels = ("source-closed", "compacted-closed", "maintenance-after") if compact else ("maintenance-before", "maintenance-after")
    maintenance = execution is not None and label in maintenance_labels and applied == 14
    if label != expected_label and not (label == "restored-closed" and applied == 38) and not maintenance:
        raise ValueError("ObservationLabelRequired")
    output = canonical(Path(request["output"]), directory=True)
    store_directory = Path(execution["store_directory"]) if execution is not None else output / "store"
    if compact and (label in ("compacted-closed", "maintenance-after", "restored-closed") or applied > 14):
        store_directory = Path(cast(dict[str, Any], execution)["compacted_store_directory"])
    if canonical(Path(request["database"])) != store_directory / "broker.sqlite3":
        raise ValueError("RegisteredActorDatabaseRequired")
    if request["native_application_bytes"] is not None and (case["variant"] != "candidate" or type(request["native_application_bytes"]) is not int or request["native_application_bytes"] < 0):
        raise ValueError("ActualNativeCounterRequired")
    snapshot_request = {"database": request["database"], "output": str(output / ("snapshot-" + label)), "label": label, "expected": expected_state(value, domain, applied), "quiescence": {"primary_status": "ok", "reads_drained": True, "proofs_drained": True, "next_mutation_blocked": True}}
    if compact:
        snapshot_request["private_copy_profile"] = "compact-copy-maintenance-resume.v4"
    request_bytes = encoded(snapshot_request)
    if len(request_bytes) > 4 * 1024 * 1024:
        raise ValueError("SnapshotHelperInputBound")
    with (output / ("snapshot-" + label + ".request.json")).open("xb") as stream:
        stream.write(request_bytes)
    record = snapshot(snapshot_request)
    if record["status"] != "verified-development-evidence":
        raise ValueError("SnapshotVerificationFailed")
    from durable_acceptance_phases import sequence
    profile = execution["schedule_profile"] if execution is not None else "original.v1"
    expected_sequence = sequence(applied, label, profile)
    decoder = record["decoder"]
    if (decoder["sequence"], decoder["anchor_sequence"], decoder["journal_records"]) != (expected_sequence, expected_sequence - 3, 3):
        raise ValueError("PerAckRetentionMismatch")
    copied = output / ("snapshot-" + label) / "broker.sqlite3"
    after = validate_saved_capture(record, copied.parent, snapshot_request["expected"], expected_sequence, 3)
    entry = None
    if applied > 0 and label not in ("maintenance-before", "source-closed", "compacted-closed"):
        previous_label = ("compacted-closed" if compact else "maintenance-before") if label == "maintenance-after" else "maintenance-after" if execution is not None and applied == 15 else "ack-38" if label == "restored-closed" else ("seeded" if applied == 1 else f"ack-{applied - 1:02d}")
        previous_applied = 14 if label == "maintenance-after" else 38 if label == "restored-closed" else applied - 1
        previous_directory = output / ("snapshot-" + previous_label)
        previous_record = decode((previous_directory / "result.json").read_bytes(), maximum=4 * 1024 * 1024)
        before = validate_saved_capture(previous_record, previous_directory, expected_state(value, domain, previous_applied), sequence(previous_applied, previous_label, profile), 3)
        ledger = Ledger()
        ledger.append(before, after, outcome="ok", native_application_bytes=request["native_application_bytes"])
        entry = ledger.records[0]
    return {"label": label, "snapshot": record, "ledger": entry, "sampling_eligible": applied > 2 and label not in ("restored-closed", "maintenance-before", "maintenance-after", "source-closed", "compacted-closed"), "schedule_profile": profile}


def verify_compaction(request: dict[str, Any]) -> dict[str, Any]:
    """Independent SQL work runs only in the separately observed protocol process."""
    strict_record(request, {"schema", "registered_case", "registered_case_binding", "execution_registration", "verification_request"}, "ClosedCompactionVerificationRequest")
    from durable_acceptance_rules import validate_execution_rules
    from durable_acceptance_controller import execution_case
    from compact_copy_evidence import verify
    validate_execution_rules(request["execution_registration"])
    execution = execution_case(Path(request["execution_registration"]["path"]), request["registered_case_binding"])
    case, _ = registered_case(request["registered_case"], request["registered_case_binding"])
    if execution["schedule_profile"] != "compact-copy-maintenance-resume.v4":
        raise ValueError("ActualCompactionProfileRequired")
    comparison = Path(execution["output"]) / "compaction/comparison"
    value = request["verification_request"]
    if value.get("schema") != "cigar.compact-copy-native-evidence-request.v2" or value.get("domain") != case["domain"]:
        raise ValueError("RegisteredNativeComparisonRequired")
    paths = {"source": comparison / "source/broker.sqlite3", "output": comparison / "output/broker.sqlite3",
             "manifest": comparison / "output/manifest.json", "native_report": comparison / "compact-native.json",
             "expected": comparison / "expected.json"}
    if type(value.get("inputs")) is not dict or set(value["inputs"]) != set(paths):
        raise ValueError("RegisteredComparisonInputsRequired")
    for role, path in paths.items():
        if value["inputs"][role].get("path") != str(path):
            raise ValueError("RegisteredComparisonPathRequired")
    expectation = expected_state(recipe(case["documents"], case["workload"]), case["domain"], 14)
    expected_mode = "sqlite-rows.v1" if case["variant"] == "candidate" else "sqlite-checkpoint.v1"
    expected_limits = {"max_database_bytes": execution["store_max_database_bytes"],
        "max_cells": execution["compactor"]["max_cells"], "max_proof_bytes": execution["compactor"]["max_proof_bytes"],
        "timeout_seconds": execution["compactor"]["timeout_seconds"]}
    if value.get("mode") != expected_mode or encoded(value.get("limits")) != encoded(expected_limits):
        raise ValueError("RegisteredCompactorLimitsRequired")
    result = verify(value)
    from compact_copy_evidence import read_bound
    identity, expected_bytes = read_bound(paths["expected"], 4 * 1024**2,
        time.monotonic() + execution["compactor"]["timeout_seconds"], body=True)
    if identity != result["inputs"]["expected"] or expected_bytes != encoded(expectation):
        raise ValueError("OriginalRecipeCompactionExpectationRequired")
    from durable_acceptance_compaction import private_bytes
    private_bytes(comparison / "independent-result.json", encoded(result), 4 * 1024 * 1024)
    return result


def compact_control(request: dict[str, Any]) -> dict[str, Any]:
    """Node's observed SDK-free seam; native processes remain actor-owned."""
    strict_record(request, {"schema", "registered_case", "registered_case_binding", "execution_registration", "operation"}, "ClosedCompactionControlRequired")
    from durable_acceptance_rules import validate_execution_rules
    from durable_acceptance_controller import execution_case
    from durable_acceptance_compaction import admit_compactor, bound_closed_source, private_bytes, retain_closed_file
    from compact_copy_evidence import read_bound, no_sidecars, verify
    validate_execution_rules(request["execution_registration"])
    execution = execution_case(Path(request["execution_registration"]["path"]), request["registered_case_binding"])
    case, _ = registered_case(request["registered_case"], request["registered_case_binding"])
    if execution["schedule_profile"] != "compact-copy-maintenance-resume.v4" or request["operation"] not in ("prepare", "finish", "activation-check"):
        raise ValueError("RegisteredCompactionControlRequired")
    maximum = execution["store_max_database_bytes"]
    from durable_acceptance_checkpoint_contract import manifest_storage_contract
    manifest_storage_contract(execution)
    spec = admit_compactor(execution["compactor"], maximum)
    until = time.monotonic() + spec["timeout_seconds"]
    root = Path(execution["output"]) / "compaction"
    source = Path(execution["store_directory"]) / "broker.sqlite3"
    destination = Path(execution["compacted_store_directory"])
    mode = "sqlite-rows.v1" if case["variant"] == "candidate" else "sqlite-checkpoint.v1"
    if request["operation"] == "activation-check":
        _, action_bytes = read_bound(root / "action.json", 1024 * 1024, until, body=True)
        action = decode(action_bytes, maximum=1024 * 1024)
        if action.get("status") != "verified-closed-before-activation" or action.get("activated") is not False:
            raise ValueError("ClosedCompactionBeforeActivationRequired")
        paths = {"source": source, "output": destination / "broker.sqlite3", "manifest": destination / "manifest.json"}
        for path in (source, destination / "broker.sqlite3"):
            no_sidecars(path)
        finals = {}
        for role, path in paths.items():
            admitted = action["originals_before_activation"][role]
            current = bound_closed_source(path, 65536 if role == "manifest" else maximum, until)
            if admitted["path"] != str(path) or current["identity"] != admitted["identity"]:
                raise ValueError("OriginalCompactionInputChangedBeforeActivation")
            finals[role] = current
        for path in (source, destination / "broker.sqlite3"):
            no_sidecars(path)
        result = {"originals": finals, "checked_ns": str(time.monotonic_ns()), "activated": False}
        private_bytes(root / "activation-check.json", encoded(result), 65536)
        return result
    if request["operation"] == "prepare":
        if destination.exists() or destination.is_symlink():
            raise ValueError("FreshCompactionDestinationRequired")
        no_sidecars(source)
        original = bound_closed_source(source, maximum, until)
        storage = {"max_database_bytes": maximum, "max_checkpoint_bytes": spec["max_checkpoint_bytes"], "max_journal_records": 3}
        native_request = {"schema": "cigar.storage-compact-request.v1", "required_capability": "storage.compact-copy.v1",
            "domain": case["domain"], "mode": mode, "graph": {"max_documents": case["documents"] + 1},
            "source": {"directory": str(source.parent), "create_directory": False, **storage},
            "destination": {"directory": str(destination), "create_directory": True, **storage},
            "timeout_seconds": spec["timeout_seconds"], "max_cells": spec["max_cells"], "max_proof_bytes": spec["max_proof_bytes"]}
        result = {"source_pre_operation": original, "native_request": native_request, "prepared_ns": str(time.monotonic_ns())}
        private_bytes(root / "prepared.json", encoded(result), 65536)
        return result
    _, prepared_bytes = read_bound(root / "prepared.json", 65536, until, body=True)
    prepared = decode(prepared_bytes, maximum=65536)
    no_sidecars(source)
    original = bound_closed_source(source, maximum, until)
    if original["identity"] != prepared["source_pre_operation"]["identity"]:
        raise ValueError("OriginalSourceChangedDuringCompaction")
    attempts = []
    for role, name in (("compactor-preflight", "preflight"), ("compactor-copy", "copy")):
        _, body = read_bound(root / name / "terminal.json", 65536, until, body=True)
        attempt = decode(body, maximum=65536)
        if attempt.get("role") != role or attempt.get("status") != "ok" or attempt.get("cleanup_complete") is not True or attempt.get("terminal") != {"code": 0, "signal": None}:
            raise ValueError("OriginalNativeCompactorTerminalRequired")
        _, command_bytes = read_bound(root / name / "command.json", 65536, until, body=True)
        command = decode(command_bytes, maximum=65536)
        _, native_input = read_bound(root / name / "stdin.json", 65537, until, body=True)
        argv = command.get("argv")
        flag = spec["preflight_flag"] if name == "preflight" else spec["copy_flag"]
        if argv != [spec["worker"]["path"], flag, "owned-stdio-release-byte.v2"] or command.get("completion_protocol") != "owned-stdio-release-byte.v2":
            raise ValueError("OriginalStdioCompactorCommandRequired")
        if not native_input.endswith(b"\n") or native_input.count(b"\n") != 1:
            raise ValueError("SingleNativeCompactorRequestRequired")
        if encoded(command.get("worker")) != encoded(spec["worker"]) or command.get("stdin_sha256") != hashlib.sha256(native_input).hexdigest() or encoded(attempt.get("argv")) != encoded(argv):
            raise ValueError("OriginalCompactorCommandReceiptJoin")
        if name == "preflight":
            _, capability_bytes = read_bound(root / name / "stdout", 65536, until, body=True)
            capability = decode(capability_bytes, maximum=65536)
            if native_input != b"\n" or encoded(capability) != encoded({"schema": "cigar.storage-compact-capabilities.v1", "capability": "storage.compact-copy.v1", "supported": True}):
                raise ValueError("ActualCompactorCapabilityRequired")
        elif native_input != encoded(prepared["native_request"]):
            raise ValueError("OriginalPreparedNativeRequestRequired")
        attempts.append(attempt)
    comparison = root / "comparison"
    comparison.mkdir(mode=0o700)
    (comparison / "source").mkdir(mode=0o700)
    (comparison / "output").mkdir(mode=0o700)
    copies = {"source": retain_closed_file(source, comparison / "source/broker.sqlite3", maximum, until),
        "output": retain_closed_file(destination / "broker.sqlite3", comparison / "output/broker.sqlite3", maximum, until),
        "manifest": retain_closed_file(destination / "manifest.json", comparison / "output/manifest.json", 65536, until),
        "native_report": retain_closed_file(root / "copy/stdout", comparison / "compact-native.json", 65536, until)}
    expected = expected_state(recipe(case["documents"], case["workload"]), case["domain"], 14)
    private_bytes(comparison / "expected.json", encoded(expected), 4 * 1024**2)
    identity, _ = read_bound(comparison / "expected.json", 4 * 1024**2, until)
    inputs = {name: item["retained"] for name, item in copies.items()}
    inputs["expected"] = {"path": str(comparison / "expected.json"), "identity": identity}
    verification = {"schema": "cigar.compact-copy-native-evidence-request.v2", "input_profile": "owned-closed-native-copies.v2",
        "mode": mode, "domain": case["domain"], "inputs": inputs,
        "limits": {"max_database_bytes": maximum, "max_cells": spec["max_cells"], "max_proof_bytes": spec["max_proof_bytes"], "timeout_seconds": spec["timeout_seconds"]}}
    private_bytes(comparison / "compact-request.json", encoded(verification), 65536)
    verified = verify(verification)
    verification_finished_ns = str(time.monotonic_ns())
    private_bytes(comparison / "independent-result.json", encoded(verified), 4 * 1024 * 1024)
    finals = {}
    for role in ("source", "output", "manifest"):
        item = copies[role]["original"]
        current = bound_closed_source(Path(item["path"]), 65536 if role == "manifest" else maximum, until)
        if current["identity"] != item["identity"]:
            raise ValueError("OriginalCompactionInputChangedBeforeActivation")
        finals[role] = current
    for path in (source, destination / "broker.sqlite3"):
        no_sidecars(path)
    result = {"schema": "cigar.acceptance-compaction-action.v1", "profile": execution["schedule_profile"],
        "status": "verified-closed-before-activation", "activated": False, "source_pre_operation": prepared["source_pre_operation"],
        "source_post_operation": original, "native_attempts": attempts, "retained_files": copies,
        "comparison": verified, "verification_finished_ns": verification_finished_ns,
        "originals_before_activation": finals, "finished_ns": str(time.monotonic_ns()),
        "primary_application_bytes_excluded": True, "physical_write_bytes": None}
    private_bytes(root / "action.json", encoded(result), 1024 * 1024)
    return result


def recipe_request(request: dict[str, Any], *, mutating: bool) -> dict[str, Any]:
    controlled = "execution_registration" in request
    strict_record(request, {"registered_case", "registered_case_binding", "index"} | ({"execution_registration"} if controlled else set()), "ClosedRecipeRequestRequired")
    if controlled:
        from durable_acceptance_rules import validate_execution_rules
        validate_execution_rules(request["execution_registration"])
        from durable_acceptance_controller import execution_case
        execution_case(Path(request["execution_registration"]["path"]), request["registered_case_binding"])
    case, _ = registered_case(request["registered_case"], request["registered_case_binding"])
    value = recipe(case["documents"], case["workload"])
    return mutation(value, case["domain"], request["index"]) if mutating else expected_state(value, case["domain"], request["index"])


def main() -> None:
    data = sys.stdin.buffer.read(4 * 1024 * 1024 + 1)
    if len(data) > 4 * 1024 * 1024:
        raise ValueError("ProtocolInputBound")
    request = decode(data, maximum=4 * 1024 * 1024)
    if sys.argv[1:] in (["--state"], ["--mutation"]):
        result = recipe_request(request, mutating=sys.argv[1:] == ["--mutation"])
    elif sys.argv[1:] == ["--admit"]:
        result = admit(request)
    elif sys.argv[1:] == ["--observe"]:
        result = observe(request)
    else:
        raise ValueError("ExplicitProtocolModeRequired")
    body = encoded(result)
    if len(body) > 4 * 1024 * 1024:
        raise ValueError("ProtocolOutputBound")
    sys.stdout.buffer.write(body)


if __name__ == "__main__":
    main()
