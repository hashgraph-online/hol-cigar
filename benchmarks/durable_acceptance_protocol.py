"""File-bound actor admission and copied-store accounting, without SDK imports."""
from __future__ import annotations

import hashlib
import json
import sys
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
    controlled = envelope.get("schema") == "cigar.acceptance-actor-envelope.v2"
    keys = {"schema", "registered_case", "registered_case_binding", "output", "snapshot_python", "protocol_sha256"}
    strict_record(envelope, keys | ({"execution_registration"} if controlled else set()), "ClosedActorEnvelopeRequired")
    if envelope["schema"] not in ("cigar.acceptance-actor-envelope.v1", "cigar.acceptance-actor-envelope.v2") or len(encoded(envelope)) > MAX_CONFIG:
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
    maintenance = execution is not None and label in ("maintenance-before", "maintenance-after") and applied == 14
    if label != expected_label and not (label == "restored-closed" and applied == 38) and not maintenance:
        raise ValueError("ObservationLabelRequired")
    output = canonical(Path(request["output"]), directory=True)
    store_directory = Path(execution["store_directory"]) if execution is not None else output / "store"
    if canonical(Path(request["database"])) != store_directory / "broker.sqlite3":
        raise ValueError("RegisteredActorDatabaseRequired")
    if request["native_application_bytes"] is not None and (case["variant"] != "candidate" or type(request["native_application_bytes"]) is not int or request["native_application_bytes"] < 0):
        raise ValueError("ActualNativeCounterRequired")
    snapshot_request = {"database": request["database"], "output": str(output / ("snapshot-" + label)), "label": label, "expected": expected_state(value, domain, applied), "quiescence": {"primary_status": "ok", "reads_drained": True, "proofs_drained": True, "next_mutation_blocked": True}}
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
    if applied > 0 and label != "maintenance-before":
        previous_label = "maintenance-before" if label == "maintenance-after" else "maintenance-after" if execution is not None and applied == 15 else "ack-38" if label == "restored-closed" else ("seeded" if applied == 1 else f"ack-{applied - 1:02d}")
        previous_applied = 14 if label == "maintenance-after" else 38 if label == "restored-closed" else applied - 1
        previous_directory = output / ("snapshot-" + previous_label)
        previous_record = decode((previous_directory / "result.json").read_bytes(), maximum=4 * 1024 * 1024)
        before = validate_saved_capture(previous_record, previous_directory, expected_state(value, domain, previous_applied), sequence(previous_applied, previous_label, profile), 3)
        ledger = Ledger()
        ledger.append(before, after, outcome="ok", native_application_bytes=request["native_application_bytes"])
        entry = ledger.records[0]
    return {"label": label, "snapshot": record, "ledger": entry, "sampling_eligible": applied > 2 and label not in ("restored-closed", "maintenance-before", "maintenance-after"), "schedule_profile": profile}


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
    return cast(dict[str, Any], mutation(value, case["domain"], request["index"]) if mutating else expected_state(value, case["domain"], request["index"]))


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
    sys.stdout.buffer.write(encoded(result))


if __name__ == "__main__":
    main()
