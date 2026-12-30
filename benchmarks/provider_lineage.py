"""Observe only original owned PIDs and kernel parent relation; no authority grant."""
from __future__ import annotations

import ctypes
import json
import sys
from pathlib import Path
from typing import Any

import provider_inventory as inventory
import provider_process as OBSERVER


def require(value: Any, code: str) -> None:
    if not value:
        raise ValueError(code)


def parent_pid(pid: int) -> int:
    require(type(pid) is int and 0 < pid < 2**31, "LineageOriginalPid")
    if sys.platform == "linux":
        with Path(f"/proc/{pid}/stat").open("rb") as stream:
            body = stream.read(8193)
        require(len(body) <= 8192, "LineageStatBound")
        raw = body.decode("ascii")
        closing = raw.rfind(")")
        require(closing > 0 and raw.split("(", 1)[0].strip() == str(pid), "LineageStatIdentity")
        fields = raw[closing + 1:].split()
        require(len(fields) >= 20 and fields[1].isdigit(), "LineageParentUnavailable")
        value = int(fields[1])
    elif sys.platform == "darwin":
        process = OBSERVER.ProcessObserver()
        info = OBSERVER.BsdInfo()
        size = ctypes.sizeof(info)
        require(process.lib.proc_pidinfo(pid, 3, 0, ctypes.byref(info), size) == size and info.words[3] == pid,
                "LineageParentUnavailable")
        value = int(info.words[4])
    else:
        raise ValueError("LineagePlatformUnsupported")
    require(0 < value < 2**31, "LineageParentUnavailable")
    return value


def observe_lineage(pid: int, expected_parent: int, *, original_deadline: float | None = None) -> dict[str, Any]:
    require(type(pid) is int and 0 < pid < 2**31, "LineageOriginalPid")
    require(type(expected_parent) is int and 0 < expected_parent < 2**31 and expected_parent != pid, "LineageExpectedParent")
    end = OBSERVER.observation_deadline(original_deadline)
    process = OBSERVER.ProcessObserver()
    child_birth, parent_birth = process.birth(pid), process.birth(expected_parent)
    require(parent_pid(pid) == expected_parent, "OriginalParentMismatch")
    inventory.deadline(end)
    child, parent = OBSERVER.observe_pair(pid, expected_parent, original_deadline=end)
    require(child["birth"] == child_birth and parent["birth"] == parent_birth and child["boot"] == parent["boot"], "LineageIdentityDrift")
    require(parent_pid(pid) == expected_parent and process.birth(pid) == child_birth and process.birth(expected_parent) == parent_birth,
            "LineageIdentityDrift")
    inventory.deadline(end)
    return {"schema": "cigar.provider-lineage-observation.v1", "child": child, "parent": parent,
            "kernel_parent_pid": expected_parent, "acceptance_enabled": False}


def observe_lineage_with_peer(pid: int, expected_parent: int, peer_pid: int, *,
                              original_deadline: float | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """One closed observation boundary; no bindings survive this call."""
    pids = (pid, expected_parent, peer_pid)
    require(all(type(value) is int and 0 < value < 2**31 for value in pids)
            and len(set(pids)) == 3, "LineageOriginalPeerPids")
    end = OBSERVER.observation_deadline(original_deadline)
    process = OBSERVER.ProcessObserver()
    births = tuple(process.birth(value) for value in pids)
    require(parent_pid(pid) == expected_parent, "OriginalParentMismatch")
    observations = OBSERVER.observe_group(pids, original_deadline=end)
    require(all(item["birth"] == birth for item, birth in zip(observations, births))
            and len({item["boot"] for item in observations}) == 1, "LineageIdentityDrift")
    require(parent_pid(pid) == expected_parent
            and tuple(process.birth(value) for value in pids) == births, "LineageIdentityDrift")
    inventory.deadline(end)
    child, parent, peer = observations
    return ({"schema": "cigar.provider-lineage-observation.v1", "child": child, "parent": parent,
             "kernel_parent_pid": expected_parent, "acceptance_enabled": False}, peer)


def observe_chain(pid: int, expected_parent: int, expected_grandparent: int, *,
                  original_deadline: float | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """One fresh observation of each process; never reused across boundaries."""
    pids = (pid, expected_parent, expected_grandparent)
    require(all(type(value) is int and 0 < value < 2**31 for value in pids)
            and len(set(pids)) == 3, "LineageOriginalChainPids")
    end = OBSERVER.observation_deadline(original_deadline)
    process = OBSERVER.ProcessObserver()
    births = tuple(process.birth(value) for value in pids)
    require(parent_pid(pid) == expected_parent and parent_pid(expected_parent) == expected_grandparent,
            "OriginalParentMismatch")
    observations: list[dict[str, Any]] = []
    for value in pids:
        inventory.deadline(end)
        observations.append(OBSERVER.observe(value, original_deadline=end))
    require(all(item["birth"] == birth for item, birth in zip(observations, births))
            and len({item["boot"] for item in observations}) == 1, "LineageIdentityDrift")
    require(parent_pid(pid) == expected_parent and parent_pid(expected_parent) == expected_grandparent
            and tuple(process.birth(value) for value in pids) == births, "LineageIdentityDrift")
    inventory.deadline(end)
    child, parent, grandparent = observations
    return ({"schema": "cigar.provider-lineage-observation.v1", "child": child, "parent": parent,
             "kernel_parent_pid": expected_parent, "acceptance_enabled": False},
            {"schema": "cigar.provider-lineage-observation.v1", "child": parent, "parent": grandparent,
             "kernel_parent_pid": expected_grandparent, "acceptance_enabled": False})


def main() -> None:
    raw = sys.stdin.buffer.read(65537)
    require(len(raw) <= 65536, "LineageInputBound")
    value = json.loads(raw)
    require(type(value) is dict and set(value) == {"schema", "pid", "parent_pid"} and value["schema"] == "cigar.provider-lineage-request.v1",
            "ClosedLineageRequest")
    require(OBSERVER.encoded(value) == raw, "CanonicalLineageRequest")
    sys.stdout.buffer.write(OBSERVER.encoded(observe_lineage(value["pid"], value["parent_pid"])))


if __name__ == "__main__":
    main()
