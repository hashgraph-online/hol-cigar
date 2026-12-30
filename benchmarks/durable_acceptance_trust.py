"""Closed cross-process verification request, with no invented trust provider.

A future independently reviewed verifier must authenticate publisher and isolated
host evidence, bind its verdict to this complete request and enforce original-run
lease chronology. File hashes authenticate neither the issuer nor the host.
No executable is loaded or spawned from a request. Until that provider is pinned
and reviewed in parent AND child closures, acceptance remains unavailable.
"""
from __future__ import annotations

from typing import Any
from pathlib import Path
import re

from durable_acceptance import MAX_RUNTIME_FILE, strict_record, strict_binding


def executable_binding(value: Any) -> dict[str, Any]:
    """Validate a closed executable descriptor without opening or spawning it."""
    item = strict_record(value, {"path", "bytes", "sha256"}, "StrictExecutableBindingRequired")
    if (type(item["path"]) is not str or not 0 < len(item["path"]) <= 4096 or not Path(item["path"]).is_absolute()
            or type(item["bytes"]) is not int or not 0 <= item["bytes"] <= MAX_RUNTIME_FILE
            or type(item["sha256"]) is not str or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None):
        raise ValueError("StrictExecutableBindingRequired")
    return dict(item)


def verification_request(value: dict[str, Any]) -> dict[str, Any]:
    strict_record(value, {"schema", "registration", "host_evidence", "artifact_evidence", "platform", "boot_identity", "child_role", "child_pid", "child_birth_id", "executable", "sdk_inventory_sha256", "started_ns", "expiry_ns"}, "ClosedChildTrustRequestRequired")
    if value["schema"] != "cigar.child-authentication-request.v1":
        raise ValueError("ChildTrustProfileRequired")
    for key in ("registration", "host_evidence", "artifact_evidence"):
        strict_binding(value[key])
    executable_binding(value["executable"])
    if value["platform"] not in ("darwin", "linux", "win32") or type(value["boot_identity"]) is not str or not 1 <= len(value["boot_identity"]) <= 128:
        raise ValueError("ChildHostScopeRequired")
    if value["child_role"] not in ("actor", "resource-monitor", "protocol") or type(value["child_pid"]) is not int or not 0 < value["child_pid"] < 2**31:
        raise ValueError("OriginalChildScopeRequired")
    for key in ("child_birth_id", "sdk_inventory_sha256"):
        item = value[key]
        if type(item) is not str or len(item) != 64 or any(char not in "0123456789abcdef" for char in item):
            raise ValueError("ExactChildIdentityDigestRequired")
    if not all(type(value[key]) is int and 0 <= value[key] < 2**63 for key in ("started_ns", "expiry_ns")) or value["started_ns"] >= value["expiry_ns"]:
        raise ValueError("OriginalChildLeaseWindowRequired")
    # Defensive normalization prevents later mutation of an admitted request.
    return {**value, **{key: dict(value[key]) for key in ("registration", "host_evidence", "artifact_evidence", "executable")}}


def authenticate_child(value: dict[str, Any]) -> None:
    verification_request(value)
    raise ValueError("ReviewedCrossProcessTrustProviderUnavailable")
