"""Controller-owned cross-window ledger and actual original actor work gate."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import time
import sys
from typing import Any

import provider_inventory as inventory
import provider_actor_replay as replay
import provider_lineage as lineage
import provider_process as observer
import process_observer
import endurance_clock_evidence
import provider_issuer
import provider_native_crypto
import provider_role_admission
import provider_signed_bridge as bridge
import provider_study_ledger as study_pages


def publish(path: Path, value: dict[str, Any], *, original_deadline: float | None = None) -> dict[str, Any]:
    end = bridge.caller_deadline(original_deadline)
    body = bridge.canonical(value)
    bridge.require(len(body) <= bridge.LIMIT, "PublicRoleProofBound")
    inventory.deadline(end)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(body)
    inventory.deadline(end)
    return bridge.binding(path, end)


class ActorGateLedger:
    """ROOT supplies pins; ledger persists across all original issuer windows.

    Only descriptive actor/resource diagnostics are connected here. Missing roles
    and the full256-case study prevent any acceptance or numerical qualification.
    """
    def __init__(self, *, registration: dict[str, Any], node: dict[str, Any],
                 issuer_program: dict[str, Any], prerequisites: dict[str, dict[str, Any]], root: Path,
                 shared_cleanup_budget: bool = False, crypto_backend: dict[str, Any] | None = None) -> None:
        bridge.require(type(shared_cleanup_budget) is bool, "OriginalLedgerCleanupProfileRequired")
        self.shared_cleanup_budget = shared_cleanup_budget
        self.crypto_backend = None if crypto_backend is None else provider_native_crypto.checked_backend(
            crypto_backend, bridge.caller_deadline(None))
        for pin in (registration, node, issuer_program):
            bridge.descriptor(pin)
        bridge.require(root.is_absolute() and root.resolve(strict=True) == root
            and root.is_dir() and root.stat().st_uid == os.getuid()
            and root.stat().st_mode & 0o777 == 0o700, "RootPrivateLedgerDirectory")
        bridge.require(type(prerequisites) is dict and set(prerequisites) == provider_role_admission.PREREQUISITES,
                       "IndependentHostVolumeIsolationArchiveAdmissionsRequired")
        for pin in prerequisites.values():
            bridge.descriptor(pin)
        self.registration = bridge.decode(bridge.canonical(registration))
        self.node = bridge.decode(bridge.canonical(node))
        self.program = bridge.decode(bridge.canonical(issuer_program))
        self.prerequisites = {category: bridge.decode(bridge.canonical(pin)) for category, pin in prerequisites.items()}
        self.root = root
        self.attempted: set[tuple[str, str, int]] = set()
        self.nonces: set[str] = set()
        self.records: list[dict[str, Any]] = []
        self.record_pins: list[dict[str, Any]] = []
        self.native_reservations: dict[tuple[str, str, int], dict[str, Any]] = {}
        self.paging: study_pages.PagedStudyLedger | None = None
        self.actual_role_plan: dict[str, Any] | None = None

    def create_issuer(self, *, deadline: float | None = None,
                      shared_cleanup_budget: bool | None = None) -> provider_issuer.OriginalIssuer:
        shared = self.shared_cleanup_budget if shared_cleanup_budget is None else shared_cleanup_budget
        if self.crypto_backend is None:
            return provider_issuer.OriginalIssuer(node=self.node, program=self.program,
                deadline=deadline, shared_cleanup_budget=shared)
        return provider_native_crypto.NativeIssuer(node=self.node, program=self.program,
            deadline=deadline, shared_cleanup_budget=shared, backend=self.crypto_backend)

    def original_issuer_matches(self, issuer: provider_issuer.OriginalIssuer) -> bool:
        if self.crypto_backend is None:
            return type(issuer) is provider_issuer.OriginalIssuer and issuer.node == self.node and issuer.program == self.program
        return (type(issuer) is provider_native_crypto.NativeIssuer and issuer.backend == self.crypto_backend
                and issuer.actor_node == self.node and issuer.program == self.program)

    def bind_study(self, manifest: dict[str, Any], *, end: float) -> None:
        bridge.require(self.paging is None and not self.attempted and not self.records,
                       "StudyLedgerAlreadyConsumed")
        self.paging = study_pages.PagedStudyLedger(registration=self.registration, manifest=manifest,
                                                 root=self.root, end=end)

    def begin_study_case(self, index: int, case: str) -> None:
        if self.paging is None:
            return
        bridge.require(len(self.attempted) == self.paging.count
                       and all(record.get("released") is True for record in self.records),
                       "StudyPriorCaseUnpublishedOrFailed")
        self.paging.begin_case(index, case)
        # Retain only the current case's <=94 full original windows. Global
        # identity/nonce sets and private immutable page chains never reset.
        self.records.clear()
        self.record_pins.clear()

    def bind_registered_roles(self, manifest: dict[str, Any], *, end: float) -> None:
        """Select actual workload roles before the first live signed boundary."""
        bridge.require(self.paging is not None and self.actual_role_plan is None
                       and not self.attempted and not self.records, "RegisteredRoleLedgerAlreadyConsumed")
        self.actual_role_plan = study_pages.derive_actual_role_plan(self.registration, manifest, end)

    def check_study_attempt(self, case: str, role: str, ordinal: int) -> None:
        if self.actual_role_plan is not None:
            study_pages.registered_role_case(self.actual_role_plan,
                {"registration": self.registration, "case": case, "role": role, "ordinal": ordinal})
        if self.paging is not None:
            bridge.require(len(self.attempted) == self.paging.count, "StudyPendingOriginalReservationRequired")
            self.paging.check_attempt(case, role, ordinal, self.attempted)

    def retain_study_case(self, path: Path, *, end: float) -> dict[str, Any]:
        bridge.require(self.paging is not None, "StudyPagedLedgerRequired")
        assert self.paging is not None
        return publish(path, {"schema": "cigar.controller-study-case-ledger.v1",
            "registration": self.registration, "plan": self.paging.plan_pin,
            "index": self.paging.case_index, "case": self.paging.plan["cases"][self.paging.case_index]["case"],
            "windows": self.record_pins, "acceptance_enabled": False}, original_deadline=end)

    def snapshot(self, path: Path, *, original_deadline: float | None = None) -> dict[str, Any]:
        end = bridge.caller_deadline(original_deadline)
        if self.paging is not None:
            return self.paging.snapshot(path, attempted_count=len(self.attempted), end=end)
        return publish(path, {"schema": "cigar.controller-role-ledger.v1", "registration": self.registration,
                              "windows": self.record_pins}, original_deadline=end)

    def authorize_actor(self, birth: dict[str, Any], *, case: str, inventories: list[dict[str, Any]],
                        end: float) -> dict[str, Any]:
        return self.authorize_role(birth["actor_pid"], birth["supervisor_pid"], case=case,
                                   role="actor", ordinal=0, inventories=inventories, end=end)

    def reserve_native(self, case: str, issuer: provider_issuer.OriginalIssuer) -> tuple[object, str]:
        """ROOT-only opaque reservation, sticky even if no native child arrives."""
        bridge.checksum(case)
        bridge.require(self.original_issuer_matches(issuer) and not issuer.closed and not issuer.failed
                       and not issuer.enrolled and issuer.shared_cleanup_budget, "RootPreparedOriginalNativeIssuerRequired")
        identity = (case, "native-initial", 0)
        bridge.require(identity not in self.attempted and len(self.attempted) < (2048 if self.paging is None else self.paging.maximum),
                       "AuthoritativeCrossWindowRoleReplay")
        self.check_study_attempt(case, "native-initial", 0)
        self.attempted.add(identity)
        nonce = os.urandom(32).hex()
        bridge.require(nonce not in self.nonces, "AuthoritativeCrossWindowNonceReplay")
        self.nonces.add(nonce)
        token = object()
        self.native_reservations[identity] = {"token": token, "issuer": issuer, "nonce": nonce,
                                             "ordinal": len(self.attempted), "used": False}
        return token, nonce

    def authorize_role(self, child_pid: int, parent_pid: int, *, case: str, role: str,
                       ordinal: int, inventories: list[dict[str, Any]], end: float,
                       root_nonce: str | None = None,
                       native_issuer: provider_issuer.OriginalIssuer | None = None,
                       native_token: object | None = None,
                       compactor_entry: tuple[Any, dict[str, Any]] | None = None) -> dict[str, Any]:
        end = bridge.caller_deadline(end)
        bridge.checksum(case)
        bridge.require(role in provider_role_admission.ROLES and type(ordinal) is int
                       and 0 <= ordinal <= 512 and (role == "protocol" or ordinal == 0), "RegisteredOriginalRoleOrdinalRequired")
        if native_issuer is not None:
            bridge.require(role == "native-initial" and ordinal == 0
                           and self.original_issuer_matches(native_issuer)
                           and not native_issuer.closed and not native_issuer.failed and not native_issuer.enrolled
                           and native_issuer.shared_cleanup_budget,
                           "RootPreparedOriginalNativeIssuerRequired")
        identity = (case, role, ordinal)
        if native_issuer is not None:
            reserved = self.native_reservations.get(identity)
            bridge.require(reserved is not None and reserved["token"] is native_token
                           and reserved["issuer"] is native_issuer and not reserved["used"]
                           and reserved["nonce"] == root_nonce, "RootOriginalNativeReservationRequired")
            assert reserved is not None
            if self.paging is not None:
                bridge.require(reserved["ordinal"] == self.paging.count + 1
                               and len(self.attempted) == reserved["ordinal"] and not self.paging.failed,
                               "StudyPendingOriginalReservationRequired")
            reserved["used"] = True
            nonce = reserved["nonce"]
            window_ordinal = reserved["ordinal"]
        else:
            bridge.require(native_token is None, "NativeReservationRoleRequired")
            bridge.require(identity not in self.attempted and len(self.attempted) < (2048 if self.paging is None else self.paging.maximum),
                           "AuthoritativeCrossWindowRoleReplay")
            self.check_study_attempt(case, role, ordinal)
            self.attempted.add(identity)
            nonce = os.urandom(32).hex() if root_nonce is None else root_nonce
            bridge.checksum(nonce)
            bridge.require(nonce not in self.nonces, "AuthoritativeCrossWindowNonceReplay")
            self.nonces.add(nonce)
            window_ordinal = len(self.attempted)
        window = self.root / f"window-{window_ordinal:03d}"
        window.mkdir(mode=0o700)
        issuer: provider_issuer.OriginalIssuer | None = None
        record_pin: dict[str, Any] | None = None
        record: dict[str, Any] = {"schema": "cigar.controller-role-window.v2", "ordinal": window_ordinal,
            "case": case, "role": role, "role_ordinal": ordinal, "nonce": nonce, "previous_sha256": hashlib.sha256(bridge.canonical(self.records[-1])).hexdigest()
                if self.paging is None and self.records else self.paging.previous_window if self.paging is not None else "0" * 64, "released": False, "acceptance_enabled": False}
        try:
            def make_request(observed: dict[str, Any]) -> dict[str, Any]:
                child, parent = (bridge.identity_fields(observed[name]) for name in ("child", "parent"))
                started = time.monotonic_ns()
                expiry = min(started + 30000000000, int(end * 1_000_000_000)) if native_issuer is not None or self.shared_cleanup_budget else started + 30000000000
                value = {"schema": "cigar.child-authentication-request.v2", "registration": self.registration,
                    "case": case, "role": role, "ordinal": ordinal, "child": child, "parent": parent,
                    "nonce": nonce, "started_ns": str(started), "expiry_ns": str(expiry), "inventories": inventories}
                return bridge.request(value)
            if compactor_entry is None:
                request = make_request(lineage.observe_lineage(child_pid, parent_pid, original_deadline=end))
            else:
                from provider_study_compactor import joint_request_entry
                bridge.require(native_issuer is None and role in ("compactor-preflight", "compactor-copy")
                               and ordinal == 0, "OriginalCompactorJointRoleRequired")
                reservation, bootstrap = compactor_entry
                request = joint_request_entry(reservation, bootstrap, child_pid, parent_pid,
                    case=case, role=role, nonce=nonce, end=end, make_request=make_request)
            started, expiry = bridge.ns(request["started_ns"]), bridge.ns(request["expiry_ns"])
            issuer = native_issuer if native_issuer is not None else self.create_issuer(deadline=end)
            if native_issuer is not None:
                issuer.revalidate_original_input(end)
            verifier_path = Path(bridge.__file__).resolve().with_name("provider_verify.mjs")
            sources: set[Path] = set()
            for module in (bridge, inventory, lineage, observer, process_observer,
                           endurance_clock_evidence, provider_issuer, provider_role_admission, study_pages):
                filename = module.__file__
                if filename is None:
                    raise ValueError("OriginalModuleSourceUnavailable")
                sources.add(Path(filename).resolve())
            sources |= {Path(self.program["path"]), verifier_path, Path(__file__).resolve()}
            if native_issuer is not None:
                native_registration = replay.read(self.registration, end)
                native_sources = native_registration["payload"]["native_sources"]
                bridge.require(type(native_sources) is list and 2 <= len(native_sources) <= 16,
                               "RootNativeSourceClosureRequired")
                for source_pin in native_sources:
                    bridge.descriptor(source_pin)
                    source_path = Path(source_pin["path"])
                    bridge.require(bridge.binding(source_path, end) == source_pin, "RootNativeSourceDrift")
                    sources.add(source_path)
            if self.crypto_backend is not None:
                sources |= {Path(pin["path"]) for pin in self.crypto_backend["sources"]}
                sources |= {Path(self.crypto_backend["runtime"]["path"]), Path(self.crypto_backend["build"]["path"])}
            policy = {"schema": "cigar.root-signed-observation-policy.v1", "scope": "signed-observation-only",
                "acceptance_enabled": False, "platform": sys.platform, "provider": self.program,
                "provider_identity": issuer.original, "node": self.node, "verifier": bridge.binding(verifier_path, end),
                "sources": [bridge.binding(path, end) for path in sorted(sources)], "inventories": inventories,
                "allowed": [bridge.request_binding(request)], "started_ns": str(started),
                "expiry_ns": str(expiry), "max_requests": 1}
            if self.crypto_backend is not None:
                policy["schema"] = provider_native_crypto.POLICY_SCHEMA
                policy["backend"] = self.crypto_backend
            policy_path = window / "policy.json"
            policy_pin = publish(policy_path, policy, original_deadline=end)
            bootstrap = {"schema": "cigar.root-public-observation-bootstrap.v1", "scope": policy["scope"],
                "acceptance_enabled": False, "policy_sha256": policy_pin["sha256"],
                "key_sha256": issuer.ready["key_sha256"], "public_spki": issuer.ready["public_spki"],
                "provider_identity": issuer.original}
            enrollment_started = time.monotonic_ns()
            enrollment_reply = issuer.enroll(policy_sha256=policy_pin["sha256"], requests=[request], expiry_ns=str(expiry), deadline=end)
            enrollment_finished = time.monotonic_ns()
            bridge.require(enrollment_reply == {"schema": "cigar.original-issuer-enrolled.v1",
                "policy_sha256": policy_pin["sha256"], "enrollments": 1}, "OriginalIssuerEnrollmentReceiptRequired")
            record["enrollment"] = {"requests": [request], "policy_sha256": policy_pin["sha256"],
                "expiry_ns": str(expiry), "reply": enrollment_reply,
                "started_ns": str(enrollment_started), "finished_ns": str(enrollment_finished)}
            if native_issuer is None:
                envelope = issuer.issue(request, deadline=end)
            else:
                signed_native = issuer.issue_native_initial(request, deadline=end)
                inventory.closed(signed_native, {"schema", "envelope", "native_signature", "native_message_sha256"})
                bridge.require(signed_native["schema"] == "cigar.original-issuer-native-initial.v1",
                               "RootNativeReleasePacketRequired")
                envelope = signed_native["envelope"]
                record["native_release"] = signed_native
            verifier_class = bridge.RootPinnedVerifier if self.crypto_backend is None else provider_native_crypto.NativePinnedVerifier
            verifier = verifier_class(policy_path, policy_sha256=policy_pin["sha256"],
                key_sha256=bootstrap["key_sha256"], bootstrap=bootstrap, deadline=end)
            admission = provider_role_admission.RootRoleAdmission(verifier, registration=self.registration,
                admitted_prerequisites=self.prerequisites, deadline=end)
            verification_started = time.monotonic_ns()
            proof = admission.admit_role(envelope, request, deadline=end)
            verification_finished = time.monotonic_ns()
            receipt = issuer.close(deadline=end)
            bridge.require(receipt["returncode"] == 0 and receipt["cleanup_complete"] is True,
                           "OriginalIssuerTerminalRequired")
            inventory.deadline(end)
            record.update(request=request, envelope=envelope, bootstrap=bootstrap, policy=policy,
                policy_pin=policy_pin, role_proof=proof, issuer_receipt=receipt,
                verification_started_ns=str(verification_started), verification_finished_ns=str(verification_finished),
                released=True)
        except BaseException as error:
            record["primary"] = type(error).__name__ + ":" + str(error)[:128]
            if isinstance(error, bridge.OwnedFailure) and error.original_verifier_packet is not None:
                try:
                    packet = error.original_verifier_packet
                    bridge.require(len(packet) <= bridge.LIMIT, "FailedOriginalVerifierPacketBound")
                    diagnostic = bridge.decode(packet)
                    bridge.require(bridge.canonical(diagnostic) == packet, "FailedOriginalVerifierPacketCanonical")
                    record["failed_verifier_packet"] = {"schema": "cigar.failed-original-verifier-packet.v1",
                        "packet": diagnostic, "bytes": len(packet), "sha256": hashlib.sha256(packet).hexdigest(),
                        "original_receipt": error.receipt, "delivery": "attempted", "acceptance_enabled": False}
                except BaseException as secondary:
                    # Preserve the actual verifier failure even if diagnostic formation refuses.
                    record["packet_retention_error_class"] = type(secondary).__name__
            raise
        finally:
            if issuer is not None:
                issuer.dispose()
                record["final_issuer_receipt"] = issuer.receipt
            self.records.append(record)
            try:
                record_pin = publish(window / "role-proof.json", record, original_deadline=end)
                if self.paging is not None:
                    self.paging.append(record, record_pin, end)
                self.record_pins.append(record_pin)
            except BaseException as publication_error:
                if self.paging is not None:
                    self.paging.failed = True
                record["publication_failure"] = type(publication_error).__name__
                if "primary" not in record:
                    raise
        if record_pin is None:
            raise ValueError("RetainedRoleProofPublicationUnavailable")
        return record_pin
