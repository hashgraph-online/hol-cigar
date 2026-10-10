"""Independent bounded case signatures after full streamed global ledger joins.

Historical signature verification is not new admission or proof of physical input.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import time
from typing import Any

import provider_actor_gate as gates
import provider_actor_replay as recorded
import provider_inventory as inventory
import provider_role_admission as roles
import provider_signed_bridge as bridge
import provider_study_ledger as pages


def replay_case(*, ledger_pin: dict[str, Any], case_ledger_pin: dict[str, Any],
                registration: dict[str, Any], node: dict[str, Any], program: dict[str, Any],
                archive: Path, timeout_seconds: int = 300) -> dict[str, Any]:
    return _replay_case(ledger_pin=ledger_pin, case_ledger_pin=case_ledger_pin,
                       registration=registration, node=node, program=program,
                       archive=archive, timeout_seconds=timeout_seconds, registered_roles=False)


def replay_registered_case(*, ledger_pin: dict[str, Any], case_ledger_pin: dict[str, Any],
                           registration: dict[str, Any], node: dict[str, Any], program: dict[str, Any],
                           archive: Path, timeout_seconds: int = 300) -> dict[str, Any]:
    """Public-only replay of actual registered roles, including compact phases.

    Uses the same original signed packets, issuer/verifier terminals and clock
    checks as legacy replay. Coverage is derived freshly, never from reserved
    labels or child-supplied booleans. This remains independent signature proof;
    workload, physical observations and child terminals are separate gates.
    """
    return _replay_case(ledger_pin=ledger_pin, case_ledger_pin=case_ledger_pin,
                       registration=registration, node=node, program=program,
                       archive=archive, timeout_seconds=timeout_seconds, registered_roles=True)


def _replay_case(*, ledger_pin: dict[str, Any], case_ledger_pin: dict[str, Any],
                 registration: dict[str, Any], node: dict[str, Any], program: dict[str, Any],
                 archive: Path, timeout_seconds: int, registered_roles: bool) -> dict[str, Any]:
    """Replay one <=94-window case, never retain the full registration's windows.

    Full cross-page chain and uniqueness are independently checked first. Each
    crypto child has a fresh diagnostic5s budget clamped to this bulk300s end;
    retained original verification time stays unchanged in its replay packet.
    """
    bridge.require(type(timeout_seconds) is int and 1 <= timeout_seconds <= 300,
                   "StudySignatureArchiveTimeoutRequired")
    end = time.monotonic() + timeout_seconds
    case_ledger = pages.read(case_ledger_pin, end)
    inventory.closed(case_ledger, {"schema", "registration", "plan", "index", "case", "windows", "acceptance_enabled"})
    bridge.require(case_ledger["schema"] == "cigar.controller-study-case-ledger.v1"
                   and case_ledger["registration"] == registration and case_ledger["acceptance_enabled"] is False,
                   "StudyOriginalCaseLedgerRequired")
    reduced = pages.validate_archive(ledger_pin=ledger_pin, registration=registration,
                                    end=end, selected_case=case_ledger["case"])
    root = pages.read(ledger_pin, end)
    plan = pages.read(root["plan"], end)
    actual_case: dict[str, Any] | None = None
    actual_plan: dict[str, Any] | None = None
    seen_roles: set[tuple[str, int]] = set()
    if registered_roles:
        manifest = pages.read(registration, end, maximum=pages.REGISTRATION_LIMIT, ordinary=True)
        actual_plan = pages.derive_actual_role_plan(registration, manifest, end)
        selected = [row for row in actual_plan["cases"] if row["case"] == case_ledger["case"]]
        bridge.require(len(selected) == 1, "StudyOriginalRegisteredReplayCase")
        actual_case = selected[0]
    bridge.require(case_ledger["plan"] == root["plan"] and type(case_ledger["index"]) is int
                   and 0 <= case_ledger["index"] < 256
                   and plan["cases"][case_ledger["index"]]["case"] == case_ledger["case"]
                   and case_ledger["windows"] == reduced["selected_windows"]
                   and 0 < len(case_ledger["windows"]) <= 94, "StudyStreamedCaseLedgerJoin")
    bridge.require(program["path"] == str(Path(__file__).resolve().with_name("provider_recorded_verify.mjs")),
                   "RootActualRecordedVerifierRequired")
    pages.private_directory(archive.parent)
    archive.mkdir(mode=0o700)
    completed: list[dict[str, Any]] = []
    failed_windows: list[dict[str, Any]] = []
    actor: dict[str, Any] | None = None
    primary: BaseException | None = None
    current_name: str | None = None
    current_receipt: dict[str, Any] | None = None
    current_stdout = current_stderr = b""
    try:
        for number, pin in enumerate(case_ledger["windows"]):
            current_name = f"window-{number:03d}"
            current_receipt = None
            current_stdout = current_stderr = b""
            record = pages.read(pin, end)
            if record["released"] is not True:
                # Global archive validation already requires its exact failure primary.
                # Retain it as failed, never create a packet or successful proof for it.
                failed_windows.append(pin)
                continue
            request = bridge.request(record["request"])
            role = request["role"]
            if actual_plan is not None:
                pages.registered_role_case(actual_plan, request)
                identity = (role, request["ordinal"])
                bridge.require(identity not in seen_roles, "StudyRegisteredReplayRoleDuplicate")
                seen_roles.add(identity)
            else:
                bridge.require(role in {"actor", "resource-monitor", "protocol"}, "StudyConnectedReplayRoleRequired")
            if role == "actor":
                bridge.require(actor is None and request["ordinal"] == 0, "StudyOriginalActorWindowRequired")
                actor = request["child"]
            else:
                bridge.require(actor is not None and request["parent"] == actor, "StudyOriginalActorParentJoin")
            policy, bootstrap = record["policy"], record["bootstrap"]
            bridge.require(pages.read(record["policy_pin"], end) == policy
                           and policy["allowed"] == [bridge.request_binding(request)]
                           and policy["node"] == node
                           and bootstrap["policy_sha256"] == record["policy_pin"]["sha256"]
                           == hashlib.sha256(bridge.canonical(policy)).hexdigest(), "StudyOriginalPolicyBinding")
            for source in policy["sources"]:
                bridge.require(bridge.binding(Path(source["path"]), end) == source, "StudyRecordedPolicySourceDrift")
            proof = record["role_proof"]
            signed = proof["signed_proof"]
            receipt = signed["receipt"]
            issuer = record["issuer_receipt"]
            finished = bridge.ns(record["verification_finished_ns"])
            bridge.require(bridge.ns(request["started_ns"]) <= bridge.ns(record["verification_started_ns"])
                           <= finished < bridge.ns(request["expiry_ns"])
                           and proof["request"] == request and proof["envelope"] == record["envelope"]
                           and signed["policy_sha256"] == bootstrap["policy_sha256"]
                           and signed["key_sha256"] == bootstrap["key_sha256"]
                           and issuer["returncode"] == 0 and issuer["cleanup_complete"] is True
                           and record["final_issuer_receipt"]["cleanup_complete"] is True
                           and issuer["original_observation"] == policy["provider_identity"] == bootstrap["provider_identity"]
                           and issuer["original_observation"]["pid"] == issuer["pid"]
                           and issuer["original_observation"]["executable"] == node
                           and issuer["original_observation"]["argv"] == issuer["argv"]
                           == [node["path"], policy["provider"]["path"]]
                           and receipt["returncode"] == 0 and receipt["cleanup_complete"] is True
                           and receipt["original_observation"]["pid"] == receipt["pid"]
                           and receipt["original_observation"]["executable"] == node
                           and receipt["original_observation"]["argv"] == receipt["argv"]
                           == [node["path"], "--input-type=module", "--eval", bridge.CAPSULE_DRIVER,
                               "--", policy["verifier"]["sha256"], str(policy["verifier"]["bytes"])]
                           and receipt["capsule_sha256"] == policy["verifier"]["sha256"],
                           "StudyOriginalProviderVerifierClockJoin")
            enrollment = inventory.closed(record["enrollment"],
                {"requests", "policy_sha256", "expiry_ns", "reply", "started_ns", "finished_ns"})
            bridge.require(enrollment["requests"] == [request]
                           and enrollment["policy_sha256"] == bootstrap["policy_sha256"]
                           and enrollment["expiry_ns"] == request["expiry_ns"]
                           and enrollment["reply"] == {"schema": "cigar.original-issuer-enrolled.v1",
                               "policy_sha256": bootstrap["policy_sha256"], "enrollments": 1}
                           and bridge.ns(request["started_ns"]) <= bridge.ns(enrollment["started_ns"])
                           <= bridge.ns(enrollment["finished_ns"]) <= bridge.ns(record["envelope"]["verdict"]["issued_ns"])
                           <= finished, "StudyOriginalEnrollmentJoin")
            prerequisites = proof["independent_prerequisites"]
            bridge.require(type(prerequisites) is list and len(prerequisites) == 5
                           and {item["category"] for item in prerequisites} == roles.PREREQUISITES,
                           "StudyOriginalPrerequisitesRequired")
            for item in prerequisites:
                body = recorded.read(item["root_pin"], end)
                bridge.require(body == item["body"] and body["registration"] == registration
                               and body["category"] == item["category"] and body["boot"] == request["child"]["boot"]
                               and bridge.ns(body["expiry_ns"]) > finished
                               and bridge.binding(Path(body["evidence"]["path"]), end) == body["evidence"],
                               "StudyOriginalPrerequisiteBinding")
            packet = bridge.canonical({"schema": "cigar.recorded-signature-replay.v1", "envelope": record["envelope"],
                "request": request, "public_spki": bootstrap["public_spki"], "policy_sha256": bootstrap["policy_sha256"],
                "key_sha256": bootstrap["key_sha256"], "now_ns": str(finished), "expected_node": node,
                "expected_verifier": program})
            child_end = bridge.caller_deadline(end)
            capsule = bridge.load_capsule(program, child_end)
            packet_pin = pages.publish(archive / f"{current_name}-packet.json", bridge.decode(packet), child_end)
            try:
                output, current_receipt = bridge.run_capsule(node, program, capsule, packet,
                    timeout=child_end - time.monotonic())
                current_stdout = output
            except bridge.OwnedFailure as error:
                current_receipt, current_stdout, current_stderr = error.receipt, error.stdout, error.stderr
                raise
            assert current_receipt is not None
            # Persist the original handle before reply parsing or later replay.
            postmortem_end = bridge.caller_deadline(None)
            saved = _retain_original(archive, current_name, current_receipt, current_stdout, current_stderr,
                                     postmortem_end)
            saved.update(window=pin, packet=packet_pin)
            completed.append(gates.publish(archive / f"{current_name}-original.json", saved,
                                           original_deadline=postmortem_end))
            current_receipt = None
            reply = bridge.decode(output)
            inventory.closed(reply, {"schema", "scope", "acceptance_enabled", "request_sha256", "policy_sha256", "key_sha256"})
            bridge.require(reply["schema"] == "cigar.recorded-signature-verified.v1"
                           and reply["scope"] == "signed-observation-only"
                           and reply["acceptance_enabled"] is False
                           and reply["request_sha256"] == hashlib.sha256(bridge.canonical(request)).hexdigest()
                           and reply["policy_sha256"] == bootstrap["policy_sha256"]
                           and reply["key_sha256"] == bootstrap["key_sha256"], "StudyRecordedSignatureReply")
        inventory.deadline(end)
        bridge.require(actor is not None and bool(completed), "StudyReleasedActorAndSignatureRequired")
        result = {"schema": "cigar.study-case-signature-reduction.v1", "case": case_ledger["case"],
                  "ledger": ledger_pin, "case_ledger": case_ledger_pin, "completed": completed,
                  "signatures_independently_replayed": True, "released_signatures_only": True,
                  "failed_windows": failed_windows, "input_chronology_independently_reduced": False,
                  "acceptance_authenticated": False, "numeric_acceptance": False, "release_qualified": False}
        if actual_case is not None:
            required = {(role, ordinal) for role, count in actual_case["roles"].items()
                        for ordinal in range(count)}
            result.update(schema="cigar.study-case-signature-reduction.v2",
                          registered_required_roles=[{"role": role, "count": count}
                              for role, count in actual_case["roles"].items()],
                          all_required_signatures_replayed=not failed_windows and seen_roles == required)
        return gates.publish(archive / "completion.json", result, original_deadline=bridge.caller_deadline(None))
    except BaseException as error:
        primary = error
        diagnostic: dict[str, Any] = {"schema": "cigar.study-case-signature-replay-failure.v1",
            "primary_class": type(error).__name__, "completed": completed, "failed_original": None,
            "failed_windows": failed_windows,
            "acceptance_authenticated": False, "numeric_acceptance": False, "release_qualified": False}
        try:
            postmortem_end = bridge.caller_deadline(None)
            if current_receipt is not None and current_name is not None:
                diagnostic["failed_original"] = _retain_original(archive, current_name, current_receipt,
                    current_stdout, current_stderr, postmortem_end)
            pin = gates.publish(archive / "failure.json", diagnostic, original_deadline=postmortem_end)
            setattr(primary, "study_signature_failure", pin)
        except BaseException as secondary:
            setattr(primary, "study_signature_archive_error_class", type(secondary).__name__)
        raise


def _retain_original(archive: Path, name: str, receipt: dict[str, Any], stdout: bytes,
                     stderr: bytes, end: float) -> dict[str, Any]:
    streams: dict[str, Any] = {}
    for label, raw in (("stdout", stdout), ("stderr", stderr)):
        bridge.require(len(raw) <= bridge.LIMIT, "StudyReplayRawBound")
        streams[label] = pages.publish_bytes(archive / f"{name}-{label}.raw", raw, end)
    return {"receipt": gates.publish(archive / f"{name}-receipt.json", receipt, original_deadline=end),
            "streams": streams}
