"""Explicit ROOT-pinned role admission. Does not bypass execution/reduction defaults."""
from __future__ import annotations

from pathlib import Path
import hashlib
import os
import stat
import time
from typing import Any

import provider_inventory as inventory
import provider_signed_bridge as bridge

ROLES = frozenset({"actor", "resource-monitor", "protocol", "native-initial", "native-maintenance",
                   "native-final", "compactor-preflight", "compactor-copy"})
PREREQUISITES = frozenset({"host", "volume", "isolation", "candidate-origin", "publisher-origin"})


class RootRoleAdmission:
    """Pins supplied by ROOT, never recovered from an actor's signed request.

    ROOT's independent admission is the authority assumption. This class verifies
    binding/lease/joins, not physical isolation or publisher identity by itself.
    """
    def __init__(self, verifier: bridge.RootPinnedVerifier, *, registration: dict[str, Any],
                 admitted_prerequisites: dict[str, dict[str, Any]], deadline: float | None = None) -> None:
        bridge.descriptor(registration)
        bridge.require(type(admitted_prerequisites) is dict and set(admitted_prerequisites) == PREREQUISITES,
                       "IndependentHostVolumeIsolationArchiveAdmissionsRequired")
        self.verifier = verifier
        self.registration = bridge.decode(bridge.canonical(registration))
        self.pins = {category: bridge.decode(bridge.canonical(pin)) for category, pin in admitted_prerequisites.items()}
        self.proofs: list[dict[str, Any]] = []
        self.consumed: set[tuple[str, str, int]] = set()
        self.validate_prerequisites(deadline=deadline)

    def validate_prerequisites(self, *, deadline: float | None = None) -> list[dict[str, Any]]:
        end = bridge.caller_deadline(deadline)
        bridge.require(bridge.binding(Path(self.registration["path"]), end) == self.registration,
                       "RootRegisteredStudyDrift")
        verified = []
        for category, pin in sorted(self.pins.items()):
            bridge.descriptor(pin)
            path = Path(pin["path"])
            bridge.require(path.resolve(strict=True) == path, "RootCanonicalIndependentAdmission")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                before = os.fstat(fd)
                bridge.require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                    and stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= bridge.LIMIT,
                    "RootPrivateIndependentAdmission")
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    raw = stream.read(bridge.LIMIT + 1)
                bridge.require(len(raw) == pin["bytes"] == before.st_size
                    and hashlib.sha256(raw).hexdigest() == pin["sha256"]
                    and inventory.identity(before) == inventory.identity(os.fstat(fd))
                    and inventory.identity(before) == inventory.identity(path.lstat()),
                    "RootIndependentAdmissionDrift")
                value = bridge.decode(raw)
            finally:
                os.close(fd)
            inventory.closed(value, {"schema", "category", "registration", "boot", "expiry_ns",
                                           "evidence", "authority_origin"})
            bridge.require(value["schema"] == "cigar.root-independent-admission.v1"
                and value["category"] == category and value["registration"] == self.registration
                and value["boot"] == self.verifier.policy["provider_identity"]["boot"]
                and bridge.ns(value["expiry_ns"]) > time.monotonic_ns()
                and value["authority_origin"] == "root-independently-admitted",
                "IndependentAdmissionScopeLeaseOrOrigin")
            bridge.descriptor(value["evidence"])
            bridge.require(bridge.binding(Path(value["evidence"]["path"]), end) == value["evidence"],
                           "IndependentAdmissionEvidenceDrift")
            verified.append({"category": category, "root_pin": pin, "body": value})
        return verified

    def admit_role(self, envelope: dict[str, Any], request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        end = bridge.caller_deadline(deadline)
        bridge.request(request)
        bridge.require(request["role"] in ROLES and request["registration"] == self.registration,
                       "RootRegisteredOriginalRoleRequired")
        identity = (request["case"], request["role"], request["ordinal"])
        bridge.require(identity not in self.consumed, "RootRoleAdmissionReplay")
        self.consumed.add(identity)
        prerequisites = self.validate_prerequisites(deadline=end)
        proof = self.verifier.verify(envelope, request, deadline=end)
        bridge.require(proof["receipt"]["returncode"] == 0 and proof["receipt"]["cleanup_complete"] is True,
                       "OriginalVerifierTerminalRequired")
        record = {"schema": "cigar.root-signed-role-admission.v1", "request": request, "envelope": envelope,
            "signed_proof": proof, "independent_prerequisites": prerequisites,
            "execution_enabled": False, "release_qualified": False}
        self.proofs.append(bridge.decode(bridge.canonical(record)))
        return record

    def require_case_roles(self, case: str) -> list[dict[str, Any]]:
        selected = [proof for proof in self.proofs if proof["request"]["case"] == case]
        bridge.require({proof["request"]["role"] for proof in selected} == ROLES,
                       "AllEightOriginalRoleAdmissionsRequired")
        self.validate_prerequisites()
        return selected
