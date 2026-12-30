"""Independent archived source-SDK native admission replay; never acceptance."""
from __future__ import annotations

import base64
import hashlib
import os
import stat
import sys
from pathlib import Path
import time
from typing import Any, Callable

import durable_update_ownership as ownership
import provider_actor_replay as archived
import provider_inventory as inventory
import provider_protocol_replay as retention
import provider_role_admission as roles
import provider_signed_bridge as bridge


def same(actual: Any, expected: Any, code: str) -> None:
    bridge.require(actual == expected, code)


def read_ownership_record(pin: dict[str, Any], end: float) -> dict[str, Any]:
    """Original nonsigned producer records; signed proof reader is unchanged."""
    bridge.descriptor(pin)
    path = Path(pin["path"])
    bridge.require(path.name in {"actor-ownership.json", "guardian-command.json", "guardian-birth.json", "guardian-terminal.json"}, "OriginalOwnershipRecordNameRequired")
    parent = path.parent
    before = parent.lstat()
    bridge.require(parent.is_absolute() and parent.resolve(strict=True) == parent
                   and stat.S_ISDIR(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o700
                   and before.st_uid == os.getuid(), "PrivateOriginalOwnershipDirectoryRequired")
    # Existing ordinary reader enforces fd O_NOFOLLOW, regular/current-uid,
    # exact 0600/0644 producer modes, full bounded fresh bytes/hash and
    # fd-before/after/final-path identity, duplicate/nonfinite JSON refusal.
    value = retention.ordinary(pin, end)
    same(inventory.identity(before), inventory.identity(parent.lstat()), "OriginalOwnershipDirectoryDrift")
    inventory.deadline(end)
    return value


def metadata(pins: dict[str, dict[str, Any]], *, node_sdk: bool) -> dict[str, Any]:
    """Only positive archives; denial and pending-close are separate scopes."""
    bridge.require(sys.platform in ("darwin", "linux"), "NativeArchivePlatformUnsupported")
    end = bridge.caller_deadline(None)
    inventory.closed(pins, {"ledger", "window", "relay", "ownership", "admission", "terminal", "first_init"} | ({"close"} if node_sdk else set()))
    bridge.require(type(node_sdk) is bool, "SourceSdkLanguageRequired")
    ledger = archived.read(pins["ledger"], end)
    window = archived.read(pins["window"], end)
    relay = archived.read(pins["relay"], end)
    owner = read_ownership_record(pins["ownership"], end)
    admission = archived.read(pins["admission"], end)
    terminal = archived.read(pins["terminal"], end)
    initial = archived.read(pins["first_init"], end)
    inventory.closed(window, {"schema", "scope", "acceptance_enabled", "case", "nonce", "ordinal", "command", "worker", "actor", "framework_started_ns", "framework_deadline_ns", "posix_started_ns", "posix_deadline_ns", "public_spki", "key_sha256", "provider_identity", "provider_program", "provider_node", "socket", "socket_pin", "root_identity"})
    bridge.require(window["schema"] == "cigar.root-native-window-bootstrap.v1" and window["scope"] == "signed-observation-only"
                   and window["acceptance_enabled"] is False and type(window["ordinal"]) is int and window["ordinal"] == 0, "NativeWindowSchemaRequired")
    for profile in ("framework", "posix"):
        start, finish = (bridge.ns(window[profile + name]) for name in ("_started_ns", "_deadline_ns"))
        bridge.require(0 < finish - start <= 5_000_000_000, "OriginalSeparateNativeWindowsRequired")
    command = window["command"]
    bridge.require(type(command) is list and len(command) == 8 and command[0] == window["worker"]["path"]
                   and command[1] == "--native-initial-root-signed-v1" and command[3] == window["case"]
                   and command[4] == window["nonce"] and command[5] == "posix-clock-monotonic.v1"
                   and command[6] == window["posix_deadline_ns"] and command[7] in ("--graph", "--broker"), "RegisteredNativeCommandRequired")
    key = base64.b64decode(window["public_spki"], validate=True)
    bridge.require(len(key) == 44 and key[:12].hex() == "302a300506032b6570032100"
                   and key[12:].hex() == command[2] and hashlib.sha256(key).hexdigest() == window["key_sha256"]
                   and base64.b64encode(key).decode("ascii") == window["public_spki"], "PinnedOriginalNativeKeyRequired")
    inventory.closed(relay, {"schema", "acceptance_authenticated", "release_qualified", "bootstrap", "delegate_observations", "exchanges", "errors", "cleanup_errors", "issuer_receipt", "failed_verifiers"})
    same(relay["schema"], "cigar.root-native-relay-evidence.v1", "RootNativeEvidenceSchemaRequired")
    admission_fields = {"schema", "acceptance_authenticated", "release_qualified", "handed_off", "pid", "original_deadline_ns", "sdk_clock_profile", "root_clock_profile", "native_clock_profile", "helpers", "writes", "stderr_observed"}
    if node_sdk:
        admission_fields |= {"ready_ack", "stderr"}
    else:
        admission_fields |= {"cleanup_deadline_ns", "returncode", "primary_class", "streams", "stdout_observed", "stdout_truncated", "stderr_truncated"}
    inventory.closed(admission, admission_fields)
    inventory.closed(terminal, {"schema", "pid", "cleanup_complete", "release_qualified", "stderr", "stderr_observed", "stderr_truncated"} | ({"code", "signal"} if node_sdk else {"returncode", "stderr_closed"}))
    inventory.closed(initial, {"sdk_init", "bytes", "sha256", "started_ns", "finished_ns", "accepted_bytes"} | ({"error_class"} if node_sdk else {"flushed"}))
    inventory.closed(ledger, {"schema", "registration", "windows"})
    same(ledger["schema"], "cigar.controller-role-ledger.v1", "NativeLedgerSchemaRequired")
    bridge.require(type(ledger["windows"]) is list and len(ledger["windows"]) == 2, "NativeTwoOriginalRolesRequired")
    actor, role = [archived.read(pin, end) for pin in ledger["windows"]]
    same(role["previous_sha256"], ledger["windows"][0]["sha256"], "OriginalRoleChainRequired")
    same(actor["previous_sha256"], "0" * 64, "OriginalActorChainRequired")
    bridge.require(actor["role"] == "actor" and role["role"] == "native-initial"
                   and actor["released"] is True and role["released"] is True
                   and type(actor["ordinal"]) is int and actor["ordinal"] == 1
                   and type(role["ordinal"]) is int and role["ordinal"] == 2
                   and type(role["role_ordinal"]) is int and role["role_ordinal"] == 0
                   and role["acceptance_enabled"] is False,
                   "ReleasedDiagnosticRolesRequired")
    inventory.closed(role, {"schema", "acceptance_enabled", "bootstrap", "case", "enrollment", "envelope", "final_issuer_receipt", "issuer_receipt", "native_release", "nonce", "ordinal", "policy", "policy_pin", "previous_sha256", "released", "request", "role", "role_ordinal", "role_proof", "verification_started_ns", "verification_finished_ns"})
    inventory.closed(role["role_proof"], {"schema", "request", "envelope", "execution_enabled", "release_qualified", "independent_prerequisites", "signed_proof"})
    inventory.closed(role["role_proof"]["signed_proof"], {"schema", "scope", "acceptance_enabled", "request_sha256", "policy_sha256", "key_sha256", "inventories", "lineage", "receipt"})
    request = bridge.request(role["request"])
    bridge.require(request["role"] == "native-initial" and request["ordinal"] == 0, "OriginalNativeRoleOrdinal")
    same(request["registration"], ledger["registration"], "OriginalRegistrationJoin")
    registration = archived.read(ledger["registration"], end)
    same(window["root_identity"], registration["payload"]["root_identity"], "RootWindowRegisteredIdentityOrigin")
    same(actor["request"]["registration"], ledger["registration"], "OriginalActorRegistrationJoin")
    same(role["case"], request["case"], "NativeRoleCaseJoin")
    same(request["case"], window["case"], "NativeWindowCaseJoin")
    same(request["nonce"], window["nonce"], "NativeWindowNonceJoin")
    same(request["child"]["argv"], window["command"], "NativeOriginalArgvJoin")
    same(request["child"]["executable"], window["worker"], "NativeOriginalExecutableJoin")
    same(request["parent"], actor["request"]["child"], "NativeActorParentJoin")
    same(request["parent"], window["actor"], "NativeWindowActorJoin")
    bridge.require(owner["complete"] is True and owner["cleanup_complete"] is True
                   and owner["actor_returncode"] == 0 and owner["actor_pid"] == request["parent"]["pid"]
                   and owner["supervisor_pid"] == actor["request"]["parent"]["pid"],
                   "OriginalOwnedActorTerminalRequired")
    controls = {name: read_ownership_record({key: owner["controls"][name][key] for key in ("path", "bytes", "sha256")}, end)
                for name in ("guardian-command.json", "guardian-birth.json", "guardian-terminal.json")}
    for name in controls:
        control = owner["controls"][name]
        bridge.require(control["complete_body"] is True and control["prefix_bytes"] == control["bytes"]
                       and control["prefix_sha256"] == control["sha256"], "OriginalCompleteGuardianControlsRequired")
    command_sha = hashlib.sha256(ownership.control_encoded({"command": registration["command"]})).hexdigest()
    birth = ownership.validate_birth(controls["guardian-birth.json"], owner["supervisor_pid"], command_sha)
    status = ownership.validate_status(controls["guardian-terminal.json"], birth)
    same(birth, owner["actor_birth"], "OriginalGuardianBirthJoin")
    same(controls["guardian-command.json"]["command"], registration["command"], "OriginalGuardianCommandJoin")
    bridge.require(status["returncode"] == 0 and birth["actor_pid"] == request["parent"]["pid"]
                   and owner["private_session_launch"] is True and owner["cleanup_pgid"] == birth["launch_group"]
                   and owner["reader_complete"] is True and owner["writer_complete"] is True
                   and owner["outputs_stable_at_finalize"] is True, "OriginalGuardianTerminalJoin")
    same(owner["work_admission"], ledger["windows"][0], "OriginalActorAdmissionPinJoin")
    bridge.require(relay["errors"] == [] and relay["cleanup_errors"] == []
                   and relay["failed_verifiers"] == {} and relay["acceptance_authenticated"] is False,
                   "CompletedRootNativeRelayRequired")
    same(relay["bootstrap"], pins["window"], "RootWindowOriginJoin")
    observations = relay["delegate_observations"]
    bridge.require(type(observations) is list and len(observations) == 4, "FourOriginalDelegateBoundariesRequired")
    delegate = bridge.identity_fields(observations[0]["child"])
    previous = bridge.ns(window["framework_started_ns"])
    for observed in observations:
        inventory.closed(observed, {"schema", "acceptance_enabled", "child", "parent", "kernel_parent_pid"})
        same(bridge.identity_fields(observed["child"]), delegate, "OriginalDelegateIdentityDrift")
        same(bridge.identity_fields(observed["parent"]), request["parent"], "OriginalDelegateActorJoin")
        same(observed["kernel_parent_pid"], request["parent"]["pid"], "OriginalDelegateKernelParentJoin")
        at = bridge.ns(observed["child"]["monotonic_ns"])
        bridge.require(previous <= at < bridge.ns(window["framework_deadline_ns"]), "OriginalDelegateChronology")
        previous = at
    bridge.require(delegate["pid"] != request["parent"]["pid"], "DelegateIsNotActor")
    bridge.require(admission["handed_off"] is True and admission["acceptance_authenticated"] is False
                   and admission["release_qualified"] is False and admission["pid"] == request["child"]["pid"],
                   "SourceSdkHandoffJoin")
    helpers = admission["helpers"]
    bridge.require(type(helpers) is list and len(helpers) == (1 if node_sdk else 2), "SourceSdkHelperCount")
    public = archived.read(helpers[0]["stdout"], end)
    inventory.closed(public, {"schema", "bootstrap", "policy_pin", "policy", "request", "envelope", "native_release", "admission", "root_identity", "delegate"})
    same(public["schema"], "cigar.root-native-delegated-bootstrap.v1", "RootNativePublicSchemaRequired")
    same(public["root_identity"], window["root_identity"], "RootNativePublicIdentityJoin")
    for helper in helpers:
        bridge.require(helper["cleanup_complete"] is True, "OriginalSdkHelperCleanup")
        for name in ("stdout", "stderr"):
            raw = archived.read_bytes(helper[name], end)
            same(len(raw), helper[name + "_observed"], "OriginalSdkHelperStreamCount")
    same(helpers[0]["pid"], delegate["pid"], "OriginalDelegateHandleJoin")
    same(public["delegate"], delegate, "PublicOriginalDelegateJoin")
    for name in ("request", "envelope", "bootstrap", "policy", "policy_pin", "native_release"):
        same(public[name], role[name], "OriginalNativePublicProofJoin")
    same(archived.read(role["policy_pin"], end), role["policy"], "OriginalNativePolicyBytesJoin")
    bootstrap = role["bootstrap"]
    same(bootstrap["provider_identity"], window["provider_identity"], "NativeIssuerWindowJoin")
    same(bootstrap["key_sha256"], window["key_sha256"], "NativeRootKeyJoin")
    same(bootstrap["public_spki"], window["public_spki"], "NativeRootPublicKeyJoin")
    same(role["role_proof"]["request"], request, "RetainedRoleRequestJoin")
    same(role["role_proof"]["envelope"], role["envelope"], "RetainedRoleEnvelopeJoin")
    prerequisites = role["role_proof"]["independent_prerequisites"]
    bridge.require(type(prerequisites) is list and len(prerequisites) == 5
                   and {item["category"] for item in prerequisites} == roles.PREREQUISITES, "RecordedNativePrerequisitesRequired")
    for item in prerequisites:
        same(archived.read(item["root_pin"], end), item["body"], "RecordedNativePrerequisiteBodyJoin")
        same(item["body"]["registration"], ledger["registration"], "RecordedNativePrerequisiteRegistrationJoin")
        same(bridge.binding(Path(item["body"]["evidence"]["path"]), end), item["body"]["evidence"], "RecordedNativePrerequisiteEvidenceOrigin")
    enrollment = role["enrollment"]
    for name in ("issuer_receipt", "final_issuer_receipt"):
        receipt = role[name]
        bridge.require(type(receipt["returncode"]) is int and receipt["returncode"] == 0 and receipt["cleanup_complete"] is True,
                       "OriginalNativeIssuerTerminalRequired")
    issuer = role["issuer_receipt"]
    root_issuer = relay["issuer_receipt"]
    bridge.require(root_issuer["returncode"] == 0 and root_issuer["cleanup_complete"] is True, "RetainedRootIssuerTerminalRequired")
    for name in ("pid", "argv", "original_observation", "original_cleanup_started_ns", "original_cleanup_deadline_ns"):
        same(root_issuer[name], role["final_issuer_receipt"][name], "RetainedRootIssuerOriginalIdentityBudgetJoin")
    for receipt in (issuer, role["final_issuer_receipt"], root_issuer):
        attempts = receipt["original_cleanup_attempts"]
        bridge.require(type(attempts) is list and 0 < len(attempts) <= 16, "RetainedBoundedIssuerCleanupHistory")
        bridge.require(0 < bridge.ns(receipt["original_cleanup_deadline_ns"]) - bridge.ns(receipt["original_cleanup_started_ns"]) <= 5_000_000_000, "OriginalStickyIssuerCleanupBudget")
    same(issuer["original_observation"]["executable"], window["provider_node"], "NativeIssuerOriginalRuntimeJoin")
    same(issuer["original_observation"], window["provider_identity"], "OriginalNativeIssuerObservationJoin")
    same(issuer["argv"], [window["provider_node"]["path"], window["provider_program"]["path"]], "OriginalNativeIssuerArgvJoin")
    same(role["policy"]["provider_identity"], window["provider_identity"], "OriginalNativePolicyProviderJoin")
    same(role["policy"]["node"], window["provider_node"], "OriginalNativePolicyRuntimeJoin")
    same(role["policy"]["provider"], window["provider_program"], "OriginalNativePolicySourceJoin")
    policy = role["policy"]
    bridge.require(policy["scope"] == "signed-observation-only" and policy["acceptance_enabled"] is False
                   and policy["provider_identity"] == bootstrap["provider_identity"], "OriginalDiagnosticNativePolicyRequired")
    for source in [policy["node"], policy["provider"], policy["verifier"], *policy["sources"]]:
        same(bridge.binding(Path(source["path"]), end), source, "ArchivedNativeSourceRuntimeDrift")
    signed = role["role_proof"]["signed_proof"]
    live_receipt = signed["receipt"]
    inventory.closed(live_receipt, {"argv", "capsule_bytes", "capsule_sha256", "cleanup_complete", "cleanup_errors", "deadline_ns", "input_started", "input_started_ns", "mutable_program_path_executed", "original_observation", "pid", "primary", "returncode", "stderr_bytes", "stderr_sha256", "stdout_bytes", "stdout_sha256"})
    bridge.require(live_receipt["input_started"] is True and live_receipt["mutable_program_path_executed"] is False
                   and live_receipt["cleanup_errors"] == [], "OriginalPinnedNativeVerifierCapsuleRequired")
    same(signed["policy_sha256"], role["policy_pin"]["sha256"], "OriginalNativeVerifierPolicyJoin")
    same(signed["key_sha256"], bootstrap["key_sha256"], "OriginalNativeVerifierKeyJoin")
    same(signed["request_sha256"], hashlib.sha256(bridge.canonical(request)).hexdigest(), "OriginalNativeVerifierRequestJoin")
    expected_argv = [policy["node"]["path"], "--input-type=module", "--eval", bridge.CAPSULE_DRIVER,
                     "--", policy["verifier"]["sha256"], str(policy["verifier"]["bytes"])]
    bridge.require(live_receipt["returncode"] == 0 and live_receipt["cleanup_complete"] is True
                   and live_receipt["capsule_sha256"] == policy["verifier"]["sha256"]
                   and live_receipt["original_observation"]["pid"] == live_receipt["pid"], "OriginalNativeVerifierTerminalRequired")
    same(live_receipt["argv"], expected_argv, "OriginalNativeVerifierArgvJoin")
    same(live_receipt["original_observation"]["argv"], expected_argv, "OriginalNativeVerifierKernelArgvJoin")
    same(live_receipt["original_observation"]["executable"], policy["node"], "OriginalNativeVerifierExecutableJoin")
    inventory.closed(enrollment, {"requests", "policy_sha256", "expiry_ns", "reply", "started_ns", "finished_ns"})
    same(enrollment["reply"], {"schema": "cigar.original-issuer-enrolled.v1", "policy_sha256": role["policy_pin"]["sha256"], "enrollments": 1}, "OriginalNativeEnrollmentReplyRequired")
    same(enrollment["requests"], [request], "OriginalNativeEnrollmentJoin")
    same(enrollment["policy_sha256"], role["policy_pin"]["sha256"], "OriginalNativeEnrollmentPolicyJoin")
    envelope = role["envelope"]
    inventory.closed(envelope, {"schema", "public_spki", "signature", "verdict"})
    same(envelope["schema"], "cigar.root-signed-observation-envelope.v1", "OriginalNativeEnvelopeVersion")
    same(envelope["public_spki"], window["public_spki"], "OriginalNativeEnvelopePublicKey")
    verdict = envelope["verdict"]
    inventory.closed(verdict, {"schema", "scope", "acceptance_enabled", "request", "request_sha256", "policy_sha256", "key_sha256", "issued_ns", "expiry_ns"})
    bridge.require(verdict["schema"] == "cigar.root-signed-observation-verdict.v1" and verdict["scope"] == "signed-observation-only"
                   and verdict["acceptance_enabled"] is False, "OriginalNativeVerdictProfile")
    same(verdict["request"], request, "OriginalNativeVerdictRequestJoin")
    same(verdict["request_sha256"], hashlib.sha256(bridge.canonical(request)).hexdigest(), "OriginalNativeVerdictRequestDigest")
    same(verdict["policy_sha256"], role["policy_pin"]["sha256"], "OriginalNativeVerdictPolicyDigest")
    same(verdict["key_sha256"], window["key_sha256"], "OriginalNativeVerdictKeyDigest")
    same(request["expiry_ns"], verdict["expiry_ns"], "OriginalNativeRequestVerdictEndpoint")
    same(request["expiry_ns"], admission["original_deadline_ns"], "OriginalNativeAdmissionEndpoint")
    same(request["expiry_ns"], window["framework_deadline_ns"], "OriginalNativeWindowEndpoint")
    finished = bridge.ns(role["verification_finished_ns"])
    bridge.require(bridge.ns(window["framework_started_ns"]) <= bridge.ns(request["started_ns"])
                   <= finished < bridge.ns(window["framework_deadline_ns"]), "OriginalNativeWindowRequestChronology")
    bridge.require(bridge.ns(verdict["issued_ns"]) <= finished < bridge.ns(verdict["expiry_ns"]), "OriginalNativeVerdictLease")
    bridge.require(bridge.ns(enrollment["finished_ns"]) <= bridge.ns(role["envelope"]["verdict"]["issued_ns"])
                   <= bridge.ns(role["verification_started_ns"]) <= finished < bridge.ns(request["expiry_ns"]),
                   "OriginalNativeVerificationChronology")
    ready_pin = admission["ready_ack"] if node_sdk else admission["streams"]["native_ready_ack"]
    frames = archived.read_bytes(ready_pin, end).splitlines(keepends=True)
    bridge.require(len(frames) == 2, "NativeReadyAckClosedPairRequired")
    import durable_acceptance
    ready, ack = [durable_acceptance.decode(frame, maximum=bridge.LIMIT) for frame in frames]
    fields = {"schema", "pid", "argv_sha256", "case", "nonce", "role", "ordinal", "mode", "clock_profile", "original_deadline_ns", "acceptance_authenticated"}
    inventory.closed(ready, fields | {"parent_pid"})
    inventory.closed(ack, fields)
    same(ready["schema"], "cigar.native-initial-ready.v1", "NativeReadySchemaRequired")
    same(ack["schema"], "cigar.native-initial-released.v1", "NativeAckSchemaRequired")
    for frame in (ready, ack):
        bridge.require(type(frame["pid"]) is int and type(frame["ordinal"]) is int
                       and frame["clock_profile"] == "posix-clock-monotonic.v1" and frame["mode"] == command[-1], "NativeWireDomainRequired")
        same(frame["argv_sha256"], hashlib.sha256(bridge.canonical(command)[:-1]).hexdigest(), "NativeWireArgvJoin")
        bridge.require(frame["pid"] == request["child"]["pid"] and frame["case"] == request["case"]
                       and frame["nonce"] == request["nonce"] and frame["role"] == "native-initial"
                       and frame["ordinal"] == 0 and frame["acceptance_authenticated"] is False
                       and frame["original_deadline_ns"] == window["posix_deadline_ns"], "NativeWireOriginalJoin")
    bridge.require(type(ready["parent_pid"]) is int, "OriginalNativeWireParentType")
    same(ready["parent_pid"], request["parent"]["pid"], "NativeWireParentJoin")
    same(ready["argv_sha256"], hashlib.sha256(bridge.canonical(window["command"])[:-1]).hexdigest(), "NativeWireArgvDigest")
    same(terminal["schema"], "cigar.sdk-native-terminal.v1", "SourceSdkTerminalSchemaRequired")
    same(command[-1], registration["payload"]["native"]["mode"], "RegisteredNativeCloseModeRequired")
    if node_sdk:
        closed = archived.read(pins["close"], end)
        inventory.closed(closed, {"schema", "pid", "code", "signal", "primary_class", "cleanup_complete", "original_cleanup_deadline_ns", "release_qualified"})
        bridge.require(closed["schema"] == "cigar.sdk-native-close.v1" and closed["pid"] == request["child"]["pid"]
                       and closed["primary_class"] is None and closed["cleanup_complete"] is True
                       and closed["release_qualified"] is False, "OriginalNodeCloseReceiptRequired")
        same({key: closed[key] for key in ("code", "signal")}, {key: terminal[key] for key in ("code", "signal")}, "OriginalNodeCloseTerminalJoin")
        expected_terminal = {"code": None, "signal": "SIGKILL"} if command[-1] == "--graph" else {"code": 0, "signal": None}
        same({key: terminal[key] for key in ("code", "signal")}, expected_terminal, "RegisteredNodeNativeCloseTerminalRequired")
        bridge.require(terminal["code"] is None or type(terminal["code"]) is int, "OriginalNodeTerminalCodeType")
    else:
        expected_code = -9 if command[-1] == "--graph" else 0
        bridge.require(type(terminal["returncode"]) is int and terminal["returncode"] == expected_code
                       and terminal["stderr_closed"] is True, "RegisteredPythonNativeCloseTerminalRequired")
    bridge.require(terminal["pid"] == request["child"]["pid"] and terminal["cleanup_complete"] is True
                   and terminal["stderr_truncated"] is False and terminal["release_qualified"] is False,
                   "OriginalNativeTerminalJoin")
    bridge.require(admission["native_clock_profile"] == "posix-clock-monotonic.v1"
                   and admission["root_clock_profile"] == "python-monotonic.v1"
                   and admission["sdk_clock_profile"] == ("node-hrtime.v1" if node_sdk else "python-monotonic.v1"), "SeparateOriginalSdkClockProfiles")
    bridge.require(type(initial["bytes"]) is int and type(initial["accepted_bytes"]) is int and 0 < initial["bytes"] <= bridge.LIMIT, "OriginalInitCountRequired")
    bridge.require(initial["sdk_init"] is True, "OriginalSdkInitMarkerRequired")
    bridge.checksum(initial["sha256"])
    bridge.require(bridge.ns(initial["started_ns"]) <= bridge.ns(initial["finished_ns"]), "OriginalSdkInitAttemptChronology")
    if node_sdk:
        bridge.require(initial["error_class"] is None, "OriginalNodeSdkInitNoError")
    if not node_sdk:
        bridge.require(initial["flushed"] is True, "OriginalPythonInitFlushRequired")
    bridge.require(initial["accepted_bytes"] == initial["bytes"]
                   and bridge.ns(window["framework_started_ns"]) <= bridge.ns(initial["started_ns"])
                   < bridge.ns(window["framework_deadline_ns"]), "SourceSdkFirstInitBoundary")
    bridge.require(len(relay["exchanges"]) == 1, "OriginalRootExchangeCount")
    exchange = relay["exchanges"][0]
    same(exchange["peer"], delegate, "OriginalRootPeerJoin")
    same(public["admission"]["proof"], ledger["windows"][1], "OriginalNativeRolePinJoin")
    same(exchange["nonce"], window["nonce"], "OriginalRootNonceJoin")
    same(exchange["original_deadline_ns"], window["framework_deadline_ns"], "OriginalRootFrameworkEndJoin")
    same(exchange["response_sha256"], hashlib.sha256(bridge.canonical(exchange["response"])).hexdigest(), "OriginalRootResponseHash")
    same(exchange["completion_sha256"], hashlib.sha256(bridge.canonical(exchange["completion"])).hexdigest(), "OriginalRootCompletionHash")
    for name in ("request_sha256", "response_sha256", "ack_sha256"):
        same(public["admission"][name], exchange[name], "OriginalRootExchangeHashJoin")
    same(bridge.decode(exchange["response"]["payload"].encode("ascii") + b"\n"), ledger["windows"][1], "OriginalRootReplyRolePin")
    same(public["admission"]["completion"], exchange["completion"], "OriginalRootCompletionJoin")
    bridge.require(bridge.ns(exchange["completion_write_complete_ns"]) <= bridge.ns(public["admission"]["verified_ns"])
                   <= bridge.ns(initial["started_ns"]), "RootCompletionBeforeSdkInit")
    command = window["command"]
    message = ("cigar.native-initial-release.v1\n" + "\n".join([
        str(ready["pid"]), str(ready["parent_pid"]), ready["argv_sha256"], window["case"], window["nonce"],
        "native-initial", "0", command[-1], "posix-clock-monotonic.v1", window["posix_deadline_ns"]]) + "\n")
    inventory.closed(role["native_release"], {"schema", "envelope", "native_signature", "native_message_sha256"})
    same(role["native_release"]["envelope"], role["envelope"], "NativeReleaseEnvelopeJoin")
    same(role["native_release"]["schema"], "cigar.original-issuer-native-initial.v1", "NativeReleaseSchemaRequired")
    same(hashlib.sha256(message.encode("ascii")).hexdigest(), role["native_release"]["native_message_sha256"], "NativeCustomMessageJoin")
    inventory.deadline(end)
    return {"role": role, "actor": actor, "owner": owner, "ledger": ledger, "message": message,
            "initial": initial, "registration": registration}


def replay(pins: dict[str, dict[str, Any]], *, node_sdk: bool, node: dict[str, Any],
           ordinary_verifier: dict[str, Any], native_verifier: dict[str, Any], archive_directory: Path) -> dict[str, Any]:
    info = archive_directory.lstat()
    bridge.require(archive_directory.is_absolute() and archive_directory.resolve(strict=True) == archive_directory
                   and stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(), "PrivateFreshNativeReplayArchiveRequired")
    with os.scandir(archive_directory) as entries:
        bridge.require(next(entries, None) is None, "FreshNativeReplayArchiveRequired")
    completed: dict[str, dict[str, Any]] = {}
    def persist(name: str, receipt: dict[str, Any]) -> None:
        completed[name.replace("-", "_")] = retention.retain_archive(archive_directory, name + "-verifier.json",
            {"schema": "cigar.native-replay-owned-receipt.v1", "origins": pins, "receipt": receipt, "acceptance_authenticated": False},
            original_deadline=bridge.caller_deadline(None))
    try:
        result = _replay(pins, node_sdk=node_sdk, node=node, ordinary_verifier=ordinary_verifier, native_verifier=native_verifier, persist=persist)
        result["archive_completion"] = retention.retain_archive(archive_directory, "completion.json",
            {"schema": "cigar.native-archive-replay-complete.v1", "origins": pins, "completed_verifiers": completed,
             "acceptance_authenticated": False, "release_qualified": False}, original_deadline=bridge.caller_deadline(None))
        return result
    except BaseException as error:
        postmortem = bridge.caller_deadline(None)
        failure: dict[str, Any] = {"schema": "cigar.native-archive-replay-failure.v1", "origins": pins, "completed_verifiers": completed,
            "primary_class": type(error).__name__, "acceptance_authenticated": False, "release_qualified": False}
        try:
            if isinstance(error, bridge.OwnedFailure):
                streams = {}
                for name, body in (("stdout", error.stdout), ("stderr", error.stderr)):
                    bridge.require(len(body) <= bridge.LIMIT, "NativeReplayFailedStreamBound")
                    inventory.deadline(postmortem)
                    path = archive_directory / ("failed-verifier-" + name + ".bin")
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(body)
                    streams[name] = bridge.binding(path, postmortem)
                failure["failed_receipt"] = error.receipt
                failure["failed_streams"] = streams
            pin = retention.retain_archive(archive_directory, "failure.json", failure, original_deadline=postmortem)
            setattr(error, "native_archive_failure", pin)
        except BaseException as secondary:
            setattr(error, "native_archive_error", type(secondary).__name__)
        raise


def _replay(pins: dict[str, dict[str, Any]], *, node_sdk: bool, node: dict[str, Any],
            ordinary_verifier: dict[str, Any], native_verifier: dict[str, Any], persist: Callable[[str, dict[str, Any]], None]) -> dict[str, Any]:
    bridge.require(native_verifier["path"] == str(Path(__file__).resolve().with_name("provider_native_recorded_verify.mjs")), "RootActualNativeReplayVerifierRequired")
    data = metadata(pins, node_sdk=node_sdk)
    # Existing actor replay validates its complete enrollment/prerequisite chain.
    actor = archived.replay_actor(ledger_pin=pins["ledger"], ownership=data["owner"], node=node, program=ordinary_verifier)
    persist("actor", actor["replay_receipt"])
    role = data["role"]
    end = bridge.caller_deadline(None)
    packet = bridge.canonical({"schema": "cigar.recorded-signature-replay.v1", "envelope": role["envelope"],
        "request": role["request"], "public_spki": role["bootstrap"]["public_spki"],
        "policy_sha256": role["bootstrap"]["policy_sha256"], "key_sha256": role["bootstrap"]["key_sha256"],
        "now_ns": role["verification_finished_ns"], "expected_node": node, "expected_verifier": ordinary_verifier})
    body, ordinary_receipt = bridge.run_capsule(node, ordinary_verifier, bridge.load_capsule(ordinary_verifier, end),
                                               packet, timeout=end - time.monotonic())
    persist("native-ordinary", ordinary_receipt)
    reply = bridge.decode(body)
    inventory.closed(reply, {"schema", "scope", "acceptance_enabled", "request_sha256", "policy_sha256", "key_sha256"})
    bridge.require(reply["schema"] == "cigar.recorded-signature-verified.v1" and reply["scope"] == "signed-observation-only"
                   and reply["acceptance_enabled"] is False, "ArchivedNativeOrdinaryReplyRequired")
    same(reply["policy_sha256"], role["bootstrap"]["policy_sha256"], "ArchivedNativeOrdinaryPolicyJoin")
    same(reply["key_sha256"], role["bootstrap"]["key_sha256"], "ArchivedNativeOrdinaryKeyJoin")
    same(reply["request_sha256"], hashlib.sha256(bridge.canonical(role["request"])).hexdigest(), "ArchivedNativeOrdinarySignatureJoin")
    end = bridge.caller_deadline(None)
    packet = bridge.canonical({"schema": "cigar.native-signature-replay.v1", "public_spki": role["bootstrap"]["public_spki"],
        "key_sha256": role["bootstrap"]["key_sha256"], "signature": role["native_release"]["native_signature"],
        "message_base64": base64.b64encode(data["message"].encode("ascii")).decode("ascii"), "message_sha256": role["native_release"]["native_message_sha256"]})
    body, native_receipt = bridge.run_capsule(node, native_verifier, bridge.load_capsule(native_verifier, end),
                                            packet, timeout=end - time.monotonic())
    persist("native-custom", native_receipt)
    reply = bridge.decode(body)
    inventory.closed(reply, {"schema", "acceptance_enabled", "key_sha256", "message_sha256"})
    bridge.require(reply["schema"] == "cigar.native-signature-verified.v1" and reply["acceptance_enabled"] is False, "ArchivedNativeCustomReplyRequired")
    same(reply["key_sha256"], role["bootstrap"]["key_sha256"], "ArchivedNativeCustomKeyJoin")
    same(reply["message_sha256"], role["native_release"]["native_message_sha256"], "ArchivedNativeCustomSignatureReply")
    return {"schema": "cigar.source-sdk-native-archive-replay.v1", "actor_replay": actor,
            "ordinary_native_verifier": ordinary_receipt, "custom_native_verifier": native_receipt,
            "acceptance_authenticated": False, "release_qualified": False,
            "scope": "Retained synthetic source-SDK admission only; no physical/publisher/installed/final qualification."}
