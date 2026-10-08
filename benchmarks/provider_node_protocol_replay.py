"""Independent Node protocol archival crypto and original ownership joins."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
from typing import Any

import durable_update_ownership as ownership
import provider_actor_replay as archived
import provider_inventory as inventory
import provider_protocol_exchange as protocol
import provider_protocol_replay as archive
import provider_signed_bridge as bridge


def metadata(*, registration_pin: dict[str, Any], result_pin: dict[str, Any], ledger_pin: dict[str, Any],
             terminal_pin: dict[str, Any], terminal_origin: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    end = bridge.caller_deadline(None)
    registration = archived.read(registration_pin, end)
    bridge.require(registration["schema"] == "cigar.signed-protocol-diagnostic.v1"
                   and registration["payload"]["transport_profile"] == "node-owned-delegate.v1", "NodeArchiveProfileRequired")
    result = archive.ordinary(result_pin, end)
    bridge.require(result["schema"] == "cigar.signed-protocol-diagnostic-result.v1"
                   and result["registration"] == registration_pin and result["completed"] is True
                   and result["protocol_finish_error"] is None and result["acceptance_authenticated"] is False
                   and result["numeric_acceptance"] is False and result["release_qualified"] is False,
                   "CompletedNodeDiagnosticRequired")
    owner = archive.ordinary(result["ownership"], end)
    controls: dict[str, dict[str, Any]] = {}
    for name in ("guardian-command.json", "guardian-birth.json", "guardian-terminal.json"):
        pin = owner["controls"][name]
        bridge.require(pin["complete_body"] is True and pin["prefix_bytes"] == pin["bytes"]
                       and pin["prefix_sha256"] == pin["sha256"], "OriginalNodeGuardianControlRequired")
        controls[name] = archive.ordinary({"path": pin["path"], "bytes": pin["bytes"], "sha256": pin["sha256"]}, end)
    command_sha = hashlib.sha256(ownership.control_encoded({"command": registration["command"]})).hexdigest()
    birth = ownership.validate_birth(controls["guardian-birth.json"], owner["supervisor_pid"], command_sha)
    status = ownership.validate_status(controls["guardian-terminal.json"], birth)
    bridge.require(birth == owner["actor_birth"] and birth["actor_pid"] == owner["actor_pid"]
                   and controls["guardian-command.json"]["command"] == registration["command"]
                   and status["returncode"] == owner["actor_returncode"] == 0
                   and owner["private_session_launch"] is True and owner["cleanup_pgid"] == birth["launch_group"]
                   and owner["reader_complete"] is True and owner["writer_complete"] is True
                   and owner["outputs_stable_at_finalize"] is True, "OriginalNodeGuardianTerminalJoin")
    receipt = archived.read(terminal_pin, end)
    inventory.closed(receipt, {"schema", "complete", "cleanup_error_class", "output_truncated", "primary_error_class",
        "primary_error", "input_sent_ns", "input_write_completed_ns", "delegate", "protocol", "public_record",
        "local_verification", "streams", "publication_error_class", "acceptance_authenticated"})
    bridge.require(type(terminal_origin) is str and terminal_origin == str(Path(registration["payload"]["records"]) / "node-protocol-terminal.json")
                   and receipt["schema"] == "cigar.node-owned-protocol-terminal.v1" and receipt["complete"] is True
                   and receipt["primary_error_class"] is None and receipt["primary_error"] is None
                   and receipt["cleanup_error_class"] is None and receipt["publication_error_class"] is None
                   and receipt["output_truncated"] is False and receipt["acceptance_authenticated"] is False,
                   "OriginalNodeTerminalArchiveRequired")
    public = receipt["public_record"]
    inventory.closed(public, {"schema", "bootstrap", "policy_pin", "policy", "request", "envelope", "admission", "root_identity", "delegate"})
    bridge.require(public["schema"] == "cigar.root-delegated-bootstrap.v1", "OriginalRootDelegatedBootstrapRequired")
    bootstrap, request, admission = public["bootstrap"], bridge.request(public["request"]), public["admission"]
    ledger = archived.read(ledger_pin, end)
    bridge.require(ledger["registration"] == registration_pin, "OriginalNodeLedgerRegistrationRequired")
    matches = [archived.read(pin, end) for pin in ledger["windows"] if pin == admission["proof"]]
    bridge.require(len(matches) == 1, "OriginalNodeProtocolRoleProofMissing")
    role = matches[0]
    bridge.require(role["request"] == request and role["envelope"] == public["envelope"]
                   and role["bootstrap"] == bootstrap and role["policy_pin"] == public["policy_pin"]
                   and role["policy"] == public["policy"] and archived.read(public["policy_pin"], end) == public["policy"]
                   and public["root_identity"] == registration["payload"]["root_identity"],
                   "OriginalRootNodePublicProofJoin")
    delegate_specification = registration["payload"]["delegate"]
    protocol_specification = registration["payload"]["protocols"][0]
    bridge.require(len(registration["payload"]["protocols"]) == 1
                   and request["parent"]["pid"] == owner["actor_pid"]
                   and receipt["protocol"]["pid"] == request["child"]["pid"]
                   and request["child"]["argv"] == protocol_specification["command"]
                   and request["child"]["executable"] == protocol_specification["executable"]
                   and request["case"] == admission["case"] == registration["case"]
                   and request["ordinal"] == admission["ordinal"] == protocol_specification["ordinal"] == 0
                   and request["nonce"] == protocol_specification["nonce"] and request["role"] == "protocol"
                   and admission["child"] == request["child"], "OriginalNodeProtocolParentHandleJoin")
    delegate = bridge.identity_fields(public["delegate"])
    bridge.require(receipt["delegate"]["pid"] == delegate["pid"] != request["parent"]["pid"]
                   and delegate["argv"] == delegate_specification["command"]
                   and delegate["executable"] == delegate_specification["executable"], "OriginalNodeDelegateHandleJoin")
    for name in ("delegate", "protocol"):
        terminal = receipt[name]
        bridge.require(type(terminal["pid"]) is int and type(terminal["terminal"]["code"]) is int
                       and terminal["terminal"] == {"code": 0, "signal": None}
                       and terminal["cleanup_error_class"] is None and terminal["cleanup_complete"] is True,
                       "OriginalNodeOwnedTerminalRequired")
        streams = receipt["streams"][name]
        bridge.require(streams["output_truncated"] is False, "OriginalNodeCompleteStreamsRequired")
        for stream_name in ("stdout", "stderr"):
            inventory.integer(streams[stream_name + "_observed_bytes"], 0, bridge.LIMIT)
            raw = archived.read_bytes(streams[stream_name], end)
            bridge.require(len(raw) == streams[stream_name + "_observed_bytes"], "OriginalNodeStreamCountJoin")
        if name == "delegate":
            bridge.require(archived.read(streams["stdout"], end) == public, "OriginalDelegateStdoutPacketJoin")
    evidence = archived.read_resource_record(result["protocol_evidence"], end)
    bridge.require(evidence["schema"] == "cigar.root-protocol-diagnostic-evidence.v1" and evidence["failures"] == [] and evidence["acceptance_authenticated"] is False
                   and len(evidence["exchanges"]) == 1, "OriginalNodeRootExchangeRequired")
    exchange = evidence["exchanges"][0]
    bridge.require(exchange["peer"] == delegate, "OriginalNodeDelegatePeerRequired")
    observations = exchange["delegate_observations"]
    bridge.require(type(observations) is list and len(observations) == 4, "OriginalDelegateLineageHistoryRequired")
    previous_end = bridge.ns(exchange["original_window_started_ns"])
    original_window_end = bridge.ns(exchange["original_deadline_ns"])
    for observed in observations:
        inventory.closed(observed, {"schema", "child", "parent", "kernel_parent_pid", "acceptance_enabled"})
        for name in ("child", "parent"):
            observation = observed[name]
            inventory.closed(observation, {"pid", "birth", "executable", "argv", "boot", "monotonic_ns", "monotonic_end_ns", "continuous_ns"})
            started, finished = bridge.ns(observation["monotonic_ns"]), bridge.ns(observation["monotonic_end_ns"])
            bridge.ns(observation["continuous_ns"])
            bridge.require(previous_end <= started <= finished <= original_window_end, "OriginalDelegateObservationClockOrder")
            previous_end = finished
        bridge.require(observed["schema"] == "cigar.provider-lineage-observation.v1"
                       and observed["acceptance_enabled"] is False
                       and bridge.identity_fields(observed["child"]) == delegate
                       and bridge.identity_fields(observed["parent"]) == request["parent"]
                       and type(observed["kernel_parent_pid"]) is int and observed["kernel_parent_pid"] == owner["actor_pid"], "OriginalNodeDelegateParentJoin")
    bridge.require(previous_end <= bridge.ns(exchange["completion_write_complete_ns"]), "OriginalDelegateAckBeforeCompletionRequired")
    frame = {"schema": "cigar.root-peer-frame.v1", "nonce": request["nonce"],
        "payload": protocol.canonical_text({"schema": "cigar.original-protocol-launch.v1", "case": request["case"],
                                            "child_pid": request["child"]["pid"], "ordinal": 0})}
    request_sha = hashlib.sha256(bridge.canonical(frame)).hexdigest()
    response = exchange["response"]
    inventory.closed(response, {"schema", "nonce", "request_sha256", "original_deadline_ns", "payload"})
    response_sha = hashlib.sha256(bridge.canonical(response)).hexdigest()
    ack = {"schema": "cigar.root-peer-ack.v1", "nonce": request["nonce"], "request_sha256": request_sha,
           "response_sha256": response_sha, "original_deadline_ns": exchange["original_deadline_ns"]}
    ack_sha = hashlib.sha256(bridge.canonical(ack)).hexdigest()
    completion = dict(ack, schema="cigar.root-peer-complete.v1", ack_sha256=ack_sha)
    bridge.require(response["schema"] == "cigar.root-peer-reply.v1" and response["payload"] == protocol.canonical_text(admission["proof"])
                   and response["nonce"] == exchange["nonce"] == request["nonce"]
                   and response["request_sha256"] == exchange["request_sha256"] == admission["request_sha256"] == request_sha
                   and exchange["response_sha256"] == admission["response_sha256"] == response_sha
                   and exchange["ack_sha256"] == admission["ack_sha256"] == ack_sha
                   and exchange["completion"] == admission["completion"] == completion
                   and exchange["completion_sha256"] == hashlib.sha256(bridge.canonical(completion)).hexdigest()
                   and response["original_deadline_ns"] == admission["original_deadline_ns"] == exchange["original_deadline_ns"],
                   "OriginalNodeRootHandshakeJoin")
    local = receipt["local_verification"]
    inventory.closed(local, {"schema", "actor_pid", "root_bound_actor", "request_sha256", "envelope_sha256",
        "policy_sha256", "key_sha256", "started_ns", "finished_ns", "registered_sources"})
    bridge.require(local["schema"] == "cigar.node-local-verification.v1" and local["actor_pid"] == owner["actor_pid"]
                   and local["root_bound_actor"] == request["parent"]
                   and local["request_sha256"] == hashlib.sha256(bridge.canonical(request)).hexdigest()
                   and local["envelope_sha256"] == hashlib.sha256(bridge.canonical(public["envelope"])).hexdigest()
                   and local["policy_sha256"] == bootstrap["policy_sha256"] and local["key_sha256"] == bootstrap["key_sha256"]
                   and local["registered_sources"] == {"actor": registration["payload"]["actor_source"],
                       "client": registration["payload"]["client_source"], "verification": registration["payload"]["verification_source"]},
                   "OriginalNodeLocalVerificationContentJoin")
    for pin in local["registered_sources"].values():
        bridge.require(bridge.binding(Path(pin["path"]), end) == pin, "OriginalNodeVerificationSourceDrift")
    input_ns, write_complete = bridge.ns(receipt["input_sent_ns"]), bridge.ns(receipt["input_write_completed_ns"])
    bridge.require(bridge.ns(role["verification_finished_ns"]) <= bridge.ns(exchange["response_first_write_ns"])
                   <= bridge.ns(exchange["response_write_complete_ns"]) <= bridge.ns(exchange["completion_write_complete_ns"])
                   <= bridge.ns(admission["verified_ns"]) <= bridge.ns(local["started_ns"])
                   <= bridge.ns(local["finished_ns"]) <= input_ns <= write_complete
                   < bridge.ns(exchange["original_deadline_ns"]), "OriginalNodeVerificationBeforeInputRequired")
    normalized = {"command": request["child"]["argv"], "work_admission": admission["proof"],
        "parent_admission": owner["work_admission"], "complete": True, "cleanup_complete": True,
        "actor_returncode": 0, "actor_pid": request["child"]["pid"], "supervisor_pid": owner["actor_pid"],
        "work_released_ns": str(input_ns)}
    inventory.deadline(end)
    return owner, normalized, local


def replay_node_protocol(*, registration_pin: dict[str, Any], result_pin: dict[str, Any], ledger_pin: dict[str, Any],
                         node: dict[str, Any], program: dict[str, Any], terminal_pin: dict[str, Any],
                         terminal_origin: str, archive_directory: Path) -> dict[str, Any]:
    info = archive_directory.lstat()
    bridge.require(archive_directory.is_absolute() and archive_directory.resolve(strict=True) == archive_directory
                   and stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(),
                   "RootPrivateReplayArchiveRequired")
    with os.scandir(archive_directory) as entries:
        bridge.require(next(entries, None) is None, "ExclusiveReplayArchiveRequired")
    origins = {"registration": registration_pin, "result": result_pin, "ledger": ledger_pin,
               "terminal": terminal_pin, "terminal_origin": terminal_origin, "node": node, "program": program}
    actor_pin = None
    protocol_pin = None
    phase = "metadata"
    try:
        owner, normalized, local = metadata(registration_pin=registration_pin, result_pin=result_pin,
            ledger_pin=ledger_pin, terminal_pin=terminal_pin, terminal_origin=terminal_origin)
        phase = "actor"
        actor = archived.replay_actor(ledger_pin=ledger_pin, ownership=owner, node=node, program=program)
        actor_pin = archive.retain_archive(archive_directory, "actor-verifier.json",
            {"schema": "cigar.node-protocol-owned-verifier.v1", "role": "actor", "origins": origins,
             "receipt": actor["replay_receipt"], "acceptance_authenticated": False}, original_deadline=bridge.caller_deadline(None))
        phase = "protocol"
        child = archived.replay_role(ledger_pin=ledger_pin, ownership=normalized, node=node, program=program, role="protocol")
        post_end = bridge.caller_deadline(None)
        protocol_pin = archive.retain_archive(archive_directory, "protocol-verifier.json",
            {"schema": "cigar.node-protocol-owned-verifier.v1", "role": "protocol", "origins": origins,
             "receipt": child["replay_receipt"], "acceptance_authenticated": False}, original_deadline=post_end)
        complete = archive.retain_archive(archive_directory, "completion.json",
            {"schema": "cigar.node-protocol-replay-completion.v1", "origins": origins, "actor_receipt": actor_pin,
             "protocol_receipt": protocol_pin, "local_verification": local, "acceptance_authenticated": False}, original_deadline=post_end)
        return {"schema": "cigar.node-protocol-independent-reduction.v1", "actor_signature_verified": True,
            "protocol_signature_verified": True, "original_delegate_peer_joined": True,
            "local_verification_and_input_joined": True, "archive": complete, "actor_replay_receipt": actor["replay_receipt"],
            "protocol_replay_receipt": child["replay_receipt"], "acceptance_authenticated": False,
            "numeric_acceptance": False, "release_qualified": False, "full256_case_study_complete": False}
    except BaseException as error:
        failure: dict[str, Any] = {"schema": "cigar.node-protocol-replay-failure.v1", "origins": origins,
            "phase": phase, "actor_receipt": actor_pin, "protocol_receipt": protocol_pin,
            "primary_error_class": type(error).__name__, "primary_error": str(error)[:256], "acceptance_authenticated": False}
        try:
            post_end = bridge.caller_deadline(None)
            if isinstance(error, bridge.OwnedFailure):
                streams = {}
                for name, raw in (("stdout", error.stdout), ("stderr", error.stderr)):
                    bridge.require(len(raw) <= bridge.LIMIT, "OriginalNodeReplayFailureStreamBound")
                    path = archive_directory / (phase + "." + name)
                    inventory.deadline(post_end)
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw)
                    streams[name] = bridge.binding(path, post_end)
                failed_pin = archive.retain_archive(archive_directory, phase + "-verifier.json",
                    {"schema": "cigar.node-protocol-owned-verifier.v1", "role": phase, "origins": origins,
                     "receipt": error.receipt, "streams": streams, "acceptance_authenticated": False}, original_deadline=post_end)
                failure[phase + "_receipt"] = failed_pin
            retained = archive.retain_archive(archive_directory, "failure.json", failure, original_deadline=post_end)
            setattr(error, "node_protocol_replay_archive", retained)
        except BaseException as publication_error:
            setattr(error, "node_protocol_replay_archive_error", type(publication_error).__name__ + ":" + str(publication_error)[:128])
        raise
