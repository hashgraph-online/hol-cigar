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


def retain_archive(directory: Path, name: str, value: dict[str, Any], *, original_deadline: float) -> dict[str, Any]:
    """Independent bounded postmortem publication; never renews verification."""
    end = bridge.caller_deadline(original_deadline)
    metadata = directory.lstat()
    bridge.require(directory.is_absolute() and directory.resolve(strict=True) == directory
                   and stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.getuid()
                   and stat.S_IMODE(metadata.st_mode) == 0o700, "RootPrivateReplayArchiveRequired")
    body = bridge.canonical(value)
    path = directory / name
    inventory.deadline(end)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(body)
    inventory.deadline(end)
    return bridge.binding(path, end)


def _replay_protocol(*, registration_pin: dict[str, Any], result_pin: dict[str, Any],
                    ledger_pin: dict[str, Any], node: dict[str, Any], program: dict[str, Any],
                    terminal_pin: dict[str, Any], terminal_origin: str, archive_directory: Path) -> dict[str, Any]:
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
    metadata = archive_directory.lstat()
    bridge.require(archive_directory.is_absolute() and archive_directory.resolve(strict=True) == archive_directory
                   and stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.getuid()
                   and stat.S_IMODE(metadata.st_mode) == 0o700, "RootPrivateReplayArchiveRequired")
    with os.scandir(archive_directory) as members:
        bridge.require(next(members, None) is None, "ExclusiveReplayArchiveRequired")
    origins = {"registration": registration_pin, "result": result_pin, "ledger": ledger_pin,
               "terminal": terminal_pin, "terminal_origin": terminal_origin, "node": node, "program": program}
    # Independent signatures join original actor admission and protocol admission.
    actor = archived.replay_actor(ledger_pin=ledger_pin, ownership=owner, node=node, program=program)
    actor_receipt_pin = retain_archive(archive_directory, "actor-verifier.json",
        {"schema": "cigar.protocol-replay-owned-receipt.v1", "role": "actor", "origins": origins,
         "receipt": actor["replay_receipt"], "acceptance_authenticated": False},
        original_deadline=bridge.caller_deadline(None))
    normalized = {"command": terminal["argv"], "work_admission": admission["proof"],
        "parent_admission": owner["work_admission"], "complete": True, "cleanup_complete": terminal["streams_closed"],
        "actor_returncode": terminal["returncode"], "actor_pid": terminal["pid"],
        "supervisor_pid": owner["actor_pid"], "work_released_ns": str(input_ns)}
    try:
        child = archived.replay_role(ledger_pin=ledger_pin, ownership=normalized, node=node, program=program, role="protocol")
    except BaseException as error:
        failure: dict[str, Any] = {"schema": "cigar.protocol-replay-failure-archive.v1", "origins": origins,
            "actor_receipt": actor_receipt_pin, "primary_error_class": type(error).__name__,
            "primary_error": str(error)[:256], "acceptance_authenticated": False}
        postmortem_end = bridge.caller_deadline(None)
        setattr(error, "_protocol_archive_deadline", postmortem_end)
        try:
            if isinstance(error, bridge.OwnedFailure):
                streams = {}
                end = postmortem_end
                for name, raw in (("stdout", error.stdout), ("stderr", error.stderr)):
                    bridge.require(len(raw) <= bridge.LIMIT, "OriginalReplayFailureStreamBound")
                    path = archive_directory / ("protocol-verifier." + name)
                    inventory.deadline(end)
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw)
                    streams[name] = bridge.binding(path, end)
                failure["protocol_receipt"] = retain_archive(archive_directory, "protocol-verifier.json",
                    {"schema": "cigar.protocol-replay-owned-receipt.v1", "role": "protocol", "origins": origins,
                     "receipt": error.receipt, "streams": streams, "acceptance_authenticated": False},
                    original_deadline=postmortem_end)
            archive_pin = retain_archive(archive_directory, "failure.json", failure, original_deadline=postmortem_end)
            setattr(error, "protocol_replay_archive", archive_pin)
        except BaseException as publication_error:
            setattr(error, "protocol_replay_archive_error", type(publication_error).__name__ + ":" + str(publication_error)[:128])
        raise
    completion_end = bridge.caller_deadline(None)
    child_receipt_pin = retain_archive(archive_directory, "protocol-verifier.json",
        {"schema": "cigar.protocol-replay-owned-receipt.v1", "role": "protocol", "origins": origins,
         "receipt": child["replay_receipt"], "acceptance_authenticated": False}, original_deadline=completion_end)
    completion_pin = retain_archive(archive_directory, "completion.json",
        {"schema": "cigar.protocol-replay-completion-archive.v1", "origins": origins,
         "actor_receipt": actor_receipt_pin, "protocol_receipt": child_receipt_pin, "acceptance_authenticated": False},
        original_deadline=completion_end)
    return {"schema": "cigar.protocol-diagnostic-independent-reduction.v1",
        "actor_signature_verified": actor["actor_signature_verified"],
        "protocol_signature_verified": child["protocol_signature_verified"],
        "actor_replay_receipt": actor["replay_receipt"], "protocol_replay_receipt": child["replay_receipt"],
        "root_reply_and_original_input_joined": True, "archive": completion_pin, "acceptance_authenticated": False,
        "numeric_acceptance": False, "release_qualified": False, "full256_case_study_complete": False}


def replay_protocol(*, registration_pin: dict[str, Any], result_pin: dict[str, Any],
                    ledger_pin: dict[str, Any], node: dict[str, Any], program: dict[str, Any],
                    terminal_pin: dict[str, Any], terminal_origin: str, archive_directory: Path) -> dict[str, Any]:
    """Archive actual completed handles even when a later phase refuses."""
    metadata = archive_directory.lstat()
    bridge.require(archive_directory.is_absolute() and archive_directory.resolve(strict=True) == archive_directory
                   and stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.getuid()
                   and stat.S_IMODE(metadata.st_mode) == 0o700, "RootPrivateReplayArchiveRequired")
    with os.scandir(archive_directory) as entries:
        bridge.require(next(entries, None) is None, "ExclusiveReplayArchiveRequired")
    origins = {"registration": registration_pin, "result": result_pin, "ledger": ledger_pin,
               "terminal": terminal_pin, "terminal_origin": terminal_origin, "node": node, "program": program}
    try:
        return _replay_protocol(registration_pin=registration_pin, result_pin=result_pin, ledger_pin=ledger_pin,
            node=node, program=program, terminal_pin=terminal_pin, terminal_origin=terminal_origin,
            archive_directory=archive_directory)
    except BaseException as error:
        if getattr(error, "protocol_replay_archive", None) is not None:
            raise
        # No completion inference: only files actually published by the prior phase.
        failure: dict[str, Any] = {"schema": "cigar.protocol-replay-failure-archive.v1", "origins": origins,
            "actor_receipt": None, "protocol_receipt": None,
            "primary_error_class": type(error).__name__, "primary_error": str(error)[:256],
            "acceptance_authenticated": False}
        try:
            prior_end = getattr(error, "_protocol_archive_deadline", None)
            end = bridge.caller_deadline(None) if prior_end is None else bridge.caller_deadline(prior_end)
            actor_path = archive_directory / "actor-verifier.json"
            if actor_path.exists():
                failure["actor_receipt"] = bridge.binding(actor_path, end)
            elif isinstance(error, bridge.OwnedFailure):
                # The first verifier itself failed: no successful actor receipt is fabricated.
                streams = {}
                for name, raw in (("stdout", error.stdout), ("stderr", error.stderr)):
                    bridge.require(len(raw) <= bridge.LIMIT, "OriginalReplayFailureStreamBound")
                    path = archive_directory / ("actor-verifier." + name)
                    inventory.deadline(end)
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw)
                    streams[name] = bridge.binding(path, end)
                failure["actor_receipt"] = retain_archive(archive_directory, "actor-verifier.json",
                    {"schema": "cigar.protocol-replay-owned-receipt.v1", "role": "actor", "origins": origins,
                     "receipt": error.receipt, "streams": streams, "acceptance_authenticated": False},
                    original_deadline=end)
            # A previous postmortem attempt may have failed after writing some originals.
            protocol_path = archive_directory / "protocol-verifier.json"
            if protocol_path.exists():
                failure["protocol_receipt"] = bridge.binding(protocol_path, end)
            earlier = getattr(error, "protocol_replay_archive_error", None)
            if earlier is not None:
                failure["earlier_publication_error"] = earlier
            archive_pin = retain_archive(archive_directory, "failure.json", failure, original_deadline=end)
            setattr(error, "protocol_replay_archive", archive_pin)
        except BaseException as publication_error:
            setattr(error, "protocol_replay_archive_error", type(publication_error).__name__ + ":" + str(publication_error)[:128])
        raise
