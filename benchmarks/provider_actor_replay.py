"""Independent recorded actor-role signature replay, never full acceptance."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import time
from typing import Any, cast

import provider_inventory as inventory
import provider_role_admission
import provider_signed_bridge as bridge


def read_bytes(pin: dict[str, Any], end: float) -> bytes:
    inventory.deadline(end)
    bridge.descriptor(pin)
    path = Path(pin["path"])
    bridge.require(pin["bytes"] <= bridge.LIMIT and bridge.binding(path, end) == pin, "RecordedProofPinDrift")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        bridge.require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
            and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == pin["bytes"], "PrivateRecordedProofFile")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(bridge.LIMIT + 1)
        bridge.require(inventory.identity(before) == inventory.identity(os.fstat(fd))
            == inventory.identity(path.lstat()), "RecordedProofReadIdentityDrift")
    finally:
        os.close(fd)
    bridge.require(len(raw) == pin["bytes"] and hashlib.sha256(raw).hexdigest() == pin["sha256"]
        and bridge.binding(path, end) == pin, "RecordedProofReadDrift")
    inventory.deadline(end)
    return raw


def read(pin: dict[str, Any], end: float) -> dict[str, Any]:
    value = bridge.decode(read_bytes(pin, end))
    bridge.require(type(value) is dict, "RecordedProofObject")
    inventory.deadline(end)
    return cast(dict[str, Any], value)


def read_resource_record(pin: dict[str, Any], end: float) -> dict[str, Any]:
    # Ordinary monitor records contain native role labels; signed profiles stay closed.
    import durable_acceptance
    value = durable_acceptance.decode(read_bytes(pin, end), maximum=bridge.LIMIT)
    inventory.deadline(end)
    return value


def replay_actor(*, ledger_pin: dict[str, Any], ownership: dict[str, Any],
                 node: dict[str, Any], program: dict[str, Any]) -> dict[str, Any]:
    return replay_role(ledger_pin=ledger_pin, ownership=ownership, node=node, program=program, role="actor")


def replay_resource(*, ledger_pin: dict[str, Any], ownership: dict[str, Any],
                    node: dict[str, Any], program: dict[str, Any]) -> dict[str, Any]:
    return replay_role(ledger_pin=ledger_pin, ownership=ownership, node=node, program=program, role="resource-monitor")


def replay_role(*, ledger_pin: dict[str, Any], ownership: dict[str, Any], node: dict[str, Any],
                program: dict[str, Any], role: str) -> dict[str, Any]:
    bridge.require(role in ("actor", "resource-monitor", "protocol"), "ConnectedOriginalRoleRequired")
    end = bridge.caller_deadline(None)
    ledger = read(ledger_pin, end)
    inventory.closed(ledger, {"schema", "registration", "windows"})
    bridge.require(ledger["schema"] == "cigar.controller-role-ledger.v1" and type(ledger["windows"]) is list
        and 0 < len(ledger["windows"]) <= 2048, "RootRecordedLedgerRequired")
    bridge.require(bridge.binding(Path(ledger["registration"]["path"]), end) == ledger["registration"],
                   "RecordedRegistrationDrift")
    registration = read(ledger["registration"], end)
    profiles = {"actor": {"cigar.signed-actor-diagnostic.v1", "cigar.signed-protocol-diagnostic.v1",
                          "cigar.signed-native-relay-diagnostic.v1"},
                "resource-monitor": {"cigar.signed-resource-diagnostic.v1"},
                "protocol": {"cigar.signed-protocol-diagnostic.v1"}}
    bridge.require(registration["schema"] in profiles[role], "RecordedDiagnosticProfile")
    bridge.require(program["path"] == str(Path(__file__).resolve().with_name("provider_recorded_verify.mjs")),
                   "RootActualRecordedVerifierRequired")
    previous = "0" * 64
    identities: set[tuple[str, str, int]] = set()
    nonces: set[str] = set()
    matched: dict[str, Any] | None = None
    for ordinal, pin in enumerate(ledger["windows"], 1):
        record = read(pin, end)
        bridge.require(record["schema"] in ("cigar.controller-actor-window.v1", "cigar.controller-role-window.v2") and record["ordinal"] == ordinal
            and record["previous_sha256"] == previous and record["released"] is True
            and record["acceptance_enabled"] is False, "RecordedLedgerChainOrFailedWindow")
        request = bridge.request(record["request"])
        legacy = record["schema"] == "cigar.controller-actor-window.v1"
        bridge.require(not legacy or request["role"] == "actor" and request["ordinal"] == 0,
                       "LegacyActorWindowRoleRequired")
        recorded_role = "actor" if legacy else record["role"]
        recorded_ordinal = 0 if legacy else record["role_ordinal"]
        identity = (request["case"], request["role"], request["ordinal"])
        bridge.require(identity not in identities and request["nonce"] not in nonces
            and request["registration"] == ledger["registration"] and request["role"] in provider_role_admission.ROLES
            and recorded_role == request["role"] and type(recorded_ordinal) is int
            and recorded_ordinal == request["ordinal"],
            "RecordedAuthoritativeLedgerReplay")
        identities.add(identity)
        nonces.add(request["nonce"])
        previous = hashlib.sha256(bridge.canonical(record)).hexdigest()
        if pin == ownership.get("work_admission"):
            bridge.require(matched is None, "UniqueOriginalActorProofRequired")
            matched = record
    if matched is None:
        raise ValueError("OriginalOwnershipRoleProofMissing")
    record = matched
    request = record["request"]
    bridge.require(request["case"] == registration["case"] and record["case"] == request["case"]
        and record["nonce"] == request["nonce"] and request["role"] == role
        and request["child"]["argv"] == ownership["command"], "RecordedCaseCommandOrNonceJoin")
    if role == "actor":
        bridge.require(ownership["command"] == registration["command"], "RecordedActorCommandJoin")
    elif role == "resource-monitor":
        from durable_acceptance_resources import __file__ as monitor_source
        if monitor_source is None:
            raise ValueError("ActualMonitorSourceUnavailable")
        config = read_resource_record(ownership["monitor_config"], end)
        monitor_result = read_resource_record(ownership["monitor_result"], end)
        bridge.require(ownership["command"] == [registration["python"]["path"], "-I", "-B",
            str(Path(monitor_source).resolve()), "--signed-monitor", str(Path(ownership["monitor_config"]["path"]).parent)]
            and request["child"]["executable"] == registration["python"]
            and ownership["ready"]["monitor"]["pid"] == request["child"]["pid"]
            and ownership["ready"]["monitor"]["birth_id"] == request["child"]["birth"]
            and ownership["ready"]["monitor"]["executable"] == request["child"]["executable"]
            and ownership["ready"]["actor"]["pid"] == request["parent"]["pid"]
            and ownership["ready"]["actor"]["birth_id"] == request["parent"]["birth"]
            and ownership["ready"]["actor"]["executable"] == request["parent"]["executable"]
            and ownership["original_monitor_cleanup"]["pid"] == request["child"]["pid"]
            and ownership["original_monitor_cleanup"]["returncode"] == 0
            and ownership["original_monitor_cleanup"]["cleanup_complete"] is True
            and config["actor_pid"] == request["parent"]["pid"]
            and all(config[key] == value for key, value in registration["monitor_specification"].items())
            and monitor_result["primary_error_class"] is None,
            "OriginalResourceConfigReadyTerminalJoin")
    else:
        specifications = registration["payload"]["protocols"]
        bridge.require(type(specifications) is list and len(specifications) == 1,
                       "SingleOriginalProtocolDiagnosticRequired")
        specification = specifications[0]
        bridge.require(request["ordinal"] == specification["ordinal"] == 0
                       and request["nonce"] == specification["nonce"]
                       and ownership["command"] == specification["command"]
                       and request["child"]["executable"] == specification["executable"],
                       "RecordedRegisteredProtocolJoin")
        actor_records = [read(pin, end) for pin in ledger["windows"] if pin == ownership["parent_admission"]]
        bridge.require(len(actor_records) == 1 and actor_records[0]["role"] == "actor"
                       and actor_records[0]["released"] is True
                       and actor_records[0]["request"]["child"] == request["parent"],
                       "RecordedOriginalActorParentJoin")
    proof = record["role_proof"]["signed_proof"]
    receipt = proof["receipt"]
    issuer = record["issuer_receipt"]
    policy, bootstrap = record["policy"], record["bootstrap"]
    if registration["schema"] in ("cigar.signed-protocol-diagnostic.v1", "cigar.signed-native-relay-diagnostic.v1"):
        enrollment = record.get("enrollment")
        bridge.require(type(enrollment) is dict, "RecordedOriginalEnrollmentRequired")
        enrollment = cast(dict[str, Any], enrollment)
        inventory.closed(enrollment, {"requests", "policy_sha256", "expiry_ns", "reply", "started_ns", "finished_ns"})
        bridge.require(enrollment["requests"] == [request]
                       and enrollment["policy_sha256"] == bootstrap["policy_sha256"]
                       and enrollment["expiry_ns"] == request["expiry_ns"]
                       and enrollment["reply"] == {"schema": "cigar.original-issuer-enrolled.v1",
                           "policy_sha256": bootstrap["policy_sha256"], "enrollments": 1}
                       and bridge.ns(request["started_ns"]) <= bridge.ns(enrollment["started_ns"])
                       <= bridge.ns(enrollment["finished_ns"]) <= bridge.ns(record["envelope"]["verdict"]["issued_ns"]),
                       "RecordedOriginalEnrollmentJoin")
    bridge.require(ownership["complete"] is True and ownership["cleanup_complete"] is True
        and type(ownership["actor_returncode"]) is int and ownership["actor_returncode"] == 0
        and type(ownership["actor_pid"]) is int and type(ownership["supervisor_pid"]) is int
        and request["child"]["pid"] == ownership["actor_pid"]
        and request["parent"]["pid"] == ownership["supervisor_pid"]
        and type(issuer["returncode"]) is int and issuer["returncode"] == 0 and issuer["cleanup_complete"] is True
        and record["final_issuer_receipt"]["cleanup_complete"] is True
        and issuer["original_observation"] == policy["provider_identity"] == bootstrap["provider_identity"]
        and type(receipt["returncode"]) is int and receipt["returncode"] == 0 and receipt["cleanup_complete"] is True
        and receipt["capsule_sha256"] == policy["verifier"]["sha256"], "OriginalRoleTerminalOrOriginJoin")
    expected_argv = [policy["node"]["path"], "--input-type=module", "--eval", bridge.CAPSULE_DRIVER,
                     "--", policy["verifier"]["sha256"], str(policy["verifier"]["bytes"])]
    bridge.require(receipt["original_observation"]["pid"] == receipt["pid"]
        and receipt["original_observation"]["executable"] == policy["node"]
        and receipt["original_observation"]["argv"] == receipt["argv"] == expected_argv
        and issuer["original_observation"]["pid"] == issuer["pid"]
        and issuer["argv"] == [policy["node"]["path"], policy["provider"]["path"]]
        and record["role_proof"]["request"] == request and record["role_proof"]["envelope"] == record["envelope"]
        and proof["policy_sha256"] == bootstrap["policy_sha256"]
        and proof["key_sha256"] == bootstrap["key_sha256"], "RetainedOriginalVerifierIssuerOrRequestJoin")
    started, finished = (bridge.ns(record[name]) for name in ("verification_started_ns", "verification_finished_ns"))
    issued = bridge.ns(record["envelope"]["verdict"]["issued_ns"])
    bridge.require(issued <= started <= finished < bridge.ns(request["expiry_ns"])
        and finished <= bridge.ns(ownership["work_released_ns"])
        and bootstrap["policy_sha256"] == record["policy_pin"]["sha256"]
        == hashlib.sha256(bridge.canonical(policy)).hexdigest(), "OriginalVerificationClockOrPolicyJoin")
    prerequisites = record["role_proof"]["independent_prerequisites"]
    bridge.require(type(prerequisites) is list and len(prerequisites) == 5
        and {item["category"] for item in prerequisites} == provider_role_admission.PREREQUISITES,
        "RecordedIndependentPrerequisitesRequired")
    for item in prerequisites:
        body = read(item["root_pin"], end)
        bridge.require(body == item["body"] and body["registration"] == request["registration"]
            and body["category"] == item["category"] and body["boot"] == request["child"]["boot"]
            and bridge.ns(body["expiry_ns"]) > finished
            and bridge.binding(Path(body["evidence"]["path"]), end) == body["evidence"],
            "RecordedIndependentAdmissionBindingOrLease")
    # This checks an archived signed lease at its retained original verification
    # time. It deliberately does not claim a presently live provider or host.
    packet_body = bridge.canonical({"schema": "cigar.recorded-signature-replay.v1", "envelope": record["envelope"],
        "request": request, "public_spki": bootstrap["public_spki"], "policy_sha256": bootstrap["policy_sha256"],
        "key_sha256": bootstrap["key_sha256"], "now_ns": str(finished), "expected_node": node,
        "expected_verifier": program})
    capsule = bridge.load_capsule(program, end)
    output, replay_receipt = bridge.run_capsule(node, program, capsule, packet_body, timeout=end - time.monotonic())
    reply = bridge.decode(output)
    bridge.require(reply["schema"] == "cigar.recorded-signature-verified.v1"
        and reply["request_sha256"] == hashlib.sha256(bridge.canonical(request)).hexdigest()
        and reply["policy_sha256"] == bootstrap["policy_sha256"]
        and reply["key_sha256"] == bootstrap["key_sha256"]
        and reply["acceptance_enabled"] is False, "RecordedSignatureReply")
    result = {"schema": "cigar.actor-diagnostic-independent-reduction.v1", "actor_signature_verified": role == "actor", "resource_signature_verified": role == "resource-monitor",
        "original_role_joined": True, "replay_receipt": replay_receipt,
        "acceptance_authenticated": False, "numeric_acceptance": False, "release_qualified": False,
        "missing_roles": sorted(provider_role_admission.ROLES - {role}), "full256_case_study_complete": False}
    if role == "protocol":
        result["protocol_signature_verified"] = True
    return result


def reduce_study_ledger(*, ledger_pin: dict[str, Any], registration: dict[str, Any],
                        timeout_seconds: int = 300) -> dict[str, Any]:
    """Independent bounded archival chain replay; original role authority unchanged.

    This 300s maximum is a separate explicit bulk metadata audit clock. Every
    original live issuer/admission remains at its own unchanged5s boundary.
    This does not independently authenticate signatures or grant acceptance.
    """
    bridge.require(type(timeout_seconds) is int and 1 <= timeout_seconds <= 300,
                   "StudyArchiveAuditTimeoutRequired")
    from provider_study_ledger import validate_archive
    return validate_archive(ledger_pin=ledger_pin, registration=registration,
                            end=time.monotonic() + timeout_seconds)


def replay_study_case_signatures(*, ledger_pin: dict[str, Any], case_ledger_pin: dict[str, Any],
                                 registration: dict[str, Any], node: dict[str, Any], program: dict[str, Any],
                                 archive: Path, timeout_seconds: int = 300) -> dict[str, Any]:
    """Explicit paged archive dispatch; legacy diagnostic replay caps stay intact."""
    from provider_study_protocol_replay import replay_case
    return replay_case(ledger_pin=ledger_pin, case_ledger_pin=case_ledger_pin,
                       registration=registration, node=node, program=program,
                       archive=archive, timeout_seconds=timeout_seconds)
