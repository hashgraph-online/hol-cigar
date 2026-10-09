"""Registered original Node-owned protocol delegate, never role authority."""
from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as observer
import provider_signed_bridge as bridge
import provider_study_protocol_client as client
import provider_protocol_exchange as protocol


def main() -> None:
    raw = sys.stdin.buffer.read(bridge.LIMIT + 1)
    bridge.require(len(raw) <= bridge.LIMIT, "StudyDelegateInputBound")
    value = bridge.decode(raw)
    inventory.closed(value, {"schema", "bootstrap", "phase", "child_pid", "actor_pid", "original_deadline_ns", "ordinal", "mode", "window"})
    bridge.require(value["schema"] == "cigar.study-protocol-delegate-input.v1"
                   and value["phase"] in {"open", "admit"}, "StudyDelegateClosedProfile")
    end = bridge.caller_deadline(bridge.ns(value["original_deadline_ns"]) / 1_000_000_000)
    inventory.integer(value["actor_pid"], 1, 2**31 - 1)
    bridge.require(value["actor_pid"] == os.getppid(), "StudyDelegateOriginalActorParent")
    chronology = protocol.ProtocolChronology(value["phase"], protocol.protocol_stderr)
    actor = chronology.run("actor", end, lambda: bridge.identity_fields(observer.observe(value["actor_pid"], original_deadline=end)))
    original = chronology.run("lineage", end, lambda: lineage.observe_lineage(os.getpid(), actor["pid"], original_deadline=end))
    bridge.require(bridge.identity_fields(original["parent"]) == actor, "StudyDelegateActorIdentityDrift")
    bootstrap = client.selected_bootstrap(value["bootstrap"])
    expected = [bootstrap["python"]["path"], "-I", "-B", str(Path(__file__).resolve())]
    bridge.require(bootstrap["runtime"] == "node" and bootstrap["protocol_delegate_command"] == expected,
                   "StudyDelegateRegisteredCommandRequired")
    reply = chronology.run("exchange", end, lambda: client.exchange(bootstrap, phase=value["phase"], child_pid=value["child_pid"], end=end, verify=False, ordinal=value["ordinal"], mode=value["mode"], window=value["window"]))
    if value["phase"] == "admit":
        relationship = chronology.run("lineage", end, lambda: lineage.observe_lineage(value["child_pid"], actor["pid"], original_deadline=end))
        bridge.require(bridge.identity_fields(relationship["parent"]) == actor
                       and bridge.identity_fields(relationship["child"]) == reply["public"]["request"]["child"],
                       "StudyDelegateOriginalProtocolParent")
    # ROOT peer, path and retained proof were authenticated by the registered
    # delegate; Node still performs actual local Ed25519 verification before the source capsule and protocol input.
    result: dict[str, Any] = {"schema": "cigar.study-protocol-delegate-output.v1", "reply": reply,
                             "delegate": bridge.identity_fields(observer.observe(os.getpid(), original_deadline=end)),
                             "actor": actor}
    inventory.deadline(end)
    sys.stdout.buffer.write(bridge.canonical(result))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
