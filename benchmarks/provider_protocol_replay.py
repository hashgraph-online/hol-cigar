"""Independent archived actor/protocol crypto and receipt joins, never acceptance."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
from typing import Any

import durable_acceptance
import durable_update_ownership as ownership
import provider_actor_replay as archived
import provider_inventory as inventory
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge


def ordinary(pin: dict[str, Any], end: float) -> dict[str, Any]:
    """Bounded ordinary ROOT records; signed records retain private canonical reader."""
    bridge.descriptor(pin)
    bridge.require(pin["bytes"] <= bridge.LIMIT, "ProtocolArchiveRecordBound")
    inventory.deadline(end)
    path = Path(pin["path"])
    bridge.require(bridge.binding(path, end) == pin, "ProtocolArchivePinDrift")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        bridge.require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                       and stat.S_IMODE(before.st_mode) in (0o600, 0o644)
                       and before.st_size == pin["bytes"], "ProtocolArchiveOriginalFileRequired")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(bridge.LIMIT + 1)
        bridge.require(inventory.identity(before) == inventory.identity(os.fstat(fd))
                       == inventory.identity(path.lstat()), "ProtocolArchiveReadIdentityDrift")
    finally:
        os.close(fd)
    bridge.require(len(body) == pin["bytes"] and hashlib.sha256(body).hexdigest() == pin["sha256"]
                   and bridge.binding(path, end) == pin, "ProtocolArchiveReadDrift")
    inventory.deadline(end)
    value = durable_acceptance.decode(body, maximum=bridge.LIMIT)
    inventory.deadline(end)
    return value


def replay_protocol(*, registration_pin: dict[str, Any], result_pin: dict[str, Any],
                    ledger_pin: dict[str, Any], node: dict[str, Any], program: dict[str, Any],
                    terminal_pin: dict[str, Any], terminal_origin: str) -> dict[str, Any]:
    """Caller supplies independently pinned ROOT archive, never ledger objects.

    Each archived signature uses the existing original five-second owned verifier
    scope. These are archival replays, not renewed observation or work authority.
    """
    end = bridge.caller_deadline(None)
    registration = archived.read(registration_pin, end)
    result = ordinary(result_pin, end)
    inventory.closed(result, {"schema", "registration", "ownership", "completed", "acceptance_authenticated",
                             "numeric_acceptance", "release_qualified", "protocol_finish_error", "protocol_evidence"})
    bridge.require(registration["schema"] == "cigar.signed-protocol-diagnostic.v1"
                   and result["schema"] == "cigar.signed-protocol-diagnostic-result.v1"
                   and result["registration"] == registration_pin and result["completed"] is True
                   and result["protocol_finish_error"] is None
                   and result["acceptance_authenticated"] is False and result["numeric_acceptance"] is False
                   and result["release_qualified"] is False, "CompletedProtocolDiagnosticRequired")
    owner = ordinary(result["ownership"], end)
    controls = {}
    for name in ("guardian-command.json", "guardian-birth.json", "guardian-terminal.json"):
        pin = owner["controls"][name]
        bridge.require(pin["complete_body"] is True and pin["prefix_bytes"] == pin["bytes"]
                       and pin["prefix_sha256"] == pin["sha256"], "OriginalCompleteGuardianControlRequired")
        controls[name] = ordinary({"path": pin["path"], "bytes": pin["bytes"], "sha256": pin["sha256"]}, end)
    command_sha = hashlib.sha256(ownership.control_encoded({"command": registration["command"]})).hexdigest()
    birth = ownership.validate_birth(controls["guardian-birth.json"], owner["supervisor_pid"], command_sha)
    status = ownership.validate_status(controls["guardian-terminal.json"], birth)
    bridge.require(birth == owner["actor_birth"] and birth["actor_pid"] == owner["actor_pid"]
                   and controls["guardian-command.json"]["command"] == registration["command"]
                   and controls["guardian-command.json"]["command_sha256"] == command_sha
                   and status["returncode"] == owner["actor_returncode"] == 0
                   and owner["private_session_launch"] is True and owner["cleanup_pgid"] == birth["launch_group"]
                   and owner["reader_complete"] is True and owner["writer_complete"] is True
                   and owner["outputs_stable_at_finalize"] is True, "OriginalGuardianActorTerminalJoin")
    terminal = archived.read_resource_record(terminal_pin, end)
    evidence = archived.read_resource_record(result["protocol_evidence"], end)
    inventory.closed(evidence, {"schema", "exchanges", "failures", "acceptance_authenticated"})
    bridge.require(evidence["schema"] == "cigar.root-protocol-diagnostic-evidence.v1"
                   and evidence["failures"] == [] and evidence["acceptance_authenticated"] is False
                   and type(evidence["exchanges"]) is list and len(evidence["exchanges"]) == 1,
                   "OriginalRootProtocolExchangeRequired")
    exchange = evidence["exchanges"][0]
    admission = terminal["proof"]
    ledger = archived.read(ledger_pin, end)
    bridge.require(ledger["registration"] == registration_pin and type(ledger["windows"]) is list,
                   "OriginalProtocolLedgerRegistrationRequired")
    matches = [archived.read(pin, end) for pin in ledger["windows"] if pin == admission["proof"]]
    bridge.require(len(matches) == 1, "OriginalProtocolRoleProofMissing")
    role = matches[0]
    request = bridge.request(role["request"])
    specification = registration["payload"]["protocols"][0]
    bridge.require(len(registration["payload"]["protocols"]) == 1
                   and type(terminal_origin) is str and terminal_origin == str(Path(registration["payload"]["records"]) / "0.protocol-terminal.json")
                   and terminal["argv"] == specification["command"] == request["child"]["argv"]
                   and terminal["observed_identity"] == admission["child"] == request["child"]
                   and terminal["pid"] == request["child"]["pid"]
                   and terminal["streams_closed"] is True and type(terminal["returncode"]) is int
                   and terminal["returncode"] == 0 and request["parent"]["pid"] == owner["actor_pid"],
                   "OriginalActorProtocolHandleAndTerminalJoin")
    bridge.require(admission["case"] == request["case"] == registration["case"]
                   and admission["ordinal"] == request["ordinal"] == specification["ordinal"] == 0
                   and request["role"] == "protocol" and request["nonce"] == exchange["nonce"] == specification["nonce"],
                   "OriginalProtocolCaseRoleOrdinalNonceJoin")
    frame = {"schema": "cigar.root-peer-frame.v1", "nonce": request["nonce"],
        "payload": protocol.canonical_text({"schema": "cigar.original-protocol-launch.v1", "case": request["case"],
                                            "child_pid": request["child"]["pid"], "ordinal": 0})}
    frame_sha = hashlib.sha256(bridge.canonical(frame)).hexdigest()
    response = exchange["response"]
    inventory.closed(response, {"schema", "nonce", "request_sha256", "original_deadline_ns", "payload"})
    bridge.require(response["schema"] == "cigar.root-peer-reply.v1"
                   and exchange["peer"] == request["parent"]
                   and response["nonce"] == request["nonce"]
                   and exchange["request_sha256"] == response["request_sha256"] == frame_sha
                   and response["payload"] == protocol.canonical_text(admission["proof"])
                   and exchange["response_sha256"] == hashlib.sha256(bridge.canonical(response)).hexdigest()
                   and exchange["original_deadline_ns"] == response["original_deadline_ns"] == admission["original_deadline_ns"],
                   "OriginalAuthenticatedRootReplyJoin")
    ack = {"schema": "cigar.root-peer-ack.v1", "nonce": request["nonce"],
           "request_sha256": frame_sha, "response_sha256": exchange["response_sha256"],
           "original_deadline_ns": response["original_deadline_ns"]}
    ack_sha = hashlib.sha256(bridge.canonical(ack)).hexdigest()
    completion = dict(ack, schema="cigar.root-peer-complete.v1", ack_sha256=ack_sha)
    bridge.require(exchange["ack_sha256"] == admission["ack_sha256"] == ack_sha
                   and exchange["completion"] == admission["completion"] == completion
                   and exchange["completion_sha256"] == hashlib.sha256(bridge.canonical(completion)).hexdigest()
                   and admission["request_sha256"] == frame_sha
                   and admission["response_sha256"] == exchange["response_sha256"],
                   "OriginalRootAckCompletionJoin")
    first_write = bridge.ns(exchange["response_first_write_ns"])
    reply_written = bridge.ns(exchange["response_write_complete_ns"])
    verified = bridge.ns(admission["verified_ns"])
    original_end = bridge.ns(exchange["original_deadline_ns"])
    input_ns = terminal["input_sent_ns"]
    bridge.require(type(input_ns) is int and bridge.ns(role["verification_finished_ns"]) <= first_write
                   <= reply_written <= bridge.ns(exchange["completion_write_complete_ns"])
                   <= verified <= input_ns <= original_end
                   and bridge.ns(owner["work_released_ns"]) <= first_write,
                   "OriginalProtocolProofReplyBeforeInputRequired")
    for name in ("stdout", "stderr"):
        archived.read_bytes(terminal[name], end)
    inventory.deadline(end)
    # Independent signatures join original actor admission and protocol admission.
    actor = archived.replay_actor(ledger_pin=ledger_pin, ownership=owner, node=node, program=program)
    normalized = {"command": terminal["argv"], "work_admission": admission["proof"],
        "parent_admission": owner["work_admission"], "complete": True, "cleanup_complete": terminal["streams_closed"],
        "actor_returncode": terminal["returncode"], "actor_pid": terminal["pid"],
        "supervisor_pid": owner["actor_pid"], "work_released_ns": str(input_ns)}
    child = archived.replay_role(ledger_pin=ledger_pin, ownership=normalized, node=node, program=program, role="protocol")
    return {"schema": "cigar.protocol-diagnostic-independent-reduction.v1",
        "actor_signature_verified": actor["actor_signature_verified"],
        "protocol_signature_verified": child["protocol_signature_verified"],
        "actor_replay_receipt": actor["replay_receipt"], "protocol_replay_receipt": child["replay_receipt"],
        "root_reply_and_original_input_joined": True, "acceptance_authenticated": False,
        "numeric_acceptance": False, "release_qualified": False, "full256_case_study_complete": False}
