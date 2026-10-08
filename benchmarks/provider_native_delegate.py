"""Registered actor-owned native delegate; authenticates ROOT, never grants authority."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import sys
import time
from typing import Any

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import provider_actor_replay as replay
import provider_inventory as inventory
import provider_launch_transport as transport
import provider_lineage as lineage
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge

canonical_text = protocol.canonical_text

def request_delegate(path: Path, socket_pin: tuple[int, ...], root_identity: dict[str, Any],
                     nonce: str, case: str, child_pid: int, actor: dict[str, Any], ordinal: int, *, end: float) -> dict[str, Any]:
    """Actor keeps original child reserved; receives public proof only, no key."""
    end = bridge.caller_deadline(end)
    bridge.checksum(nonce)
    bridge.checksum(case)
    inventory.integer(ordinal, 0, 512)
    inventory.integer(child_pid, 1, 2**31 - 1)
    actor = bridge.identity_fields(actor)
    if os.getpid() == actor["pid"]:
        bridge.require(bridge.identity_fields(observer.observe(os.getpid(), original_deadline=end)) == actor,
                       "OriginalNativeActorIdentityRequired")
    else:
        actual_parent = lineage.observe_lineage(os.getpid(), actor["pid"], original_deadline=end)
        bridge.require(bridge.identity_fields(actual_parent["parent"]) == actor, "OriginalDelegateActorParentRequired")
    root_identity = bridge.identity_fields(root_identity)
    bridge.require(transport.socket_path_pin(path) == socket_pin, "OriginalRootSocketReplaced")
    request = {"schema": "cigar.root-peer-frame.v1", "nonce": nonce,
        "payload": canonical_text({"schema": "cigar.original-native-initial-launch.v1",
                                   "case": case, "child_pid": child_pid, "ordinal": ordinal})}
    body = bridge.canonical(request)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(transport.remaining(end))
        connection.connect(str(path))
        credentials = transport.peer_identity(connection)
        bridge.require(credentials[0] == root_identity["pid"], "OriginalRootPeerRequired")
        actual = bridge.identity_fields(observer.observe(credentials[0], original_deadline=end))
        bridge.require(actual == root_identity and transport.socket_path_pin(path) == socket_pin,
                       "OriginalRootIdentityChanged")
        connection.settimeout(transport.remaining(end))
        connection.sendall(body)
        reply = bytearray()
        while b"\n" not in reply:
            connection.settimeout(transport.remaining(end))
            chunk = connection.recv(min(4096, transport.LIMIT + 1 - len(reply)))
            bridge.require(bool(chunk), "OriginalRootReplyEOF")
            reply.extend(chunk)
            bridge.require(len(reply) <= transport.LIMIT, "OriginalRootReplyBound")
        bridge.require(reply.endswith(b"\n") and reply.count(b"\n") == 1, "OriginalRootReplyTrailingBytes")
        value = bridge.decode(bytes(reply))
        inventory.closed(value, {"schema", "nonce", "request_sha256", "original_deadline_ns", "payload"})
        bridge.require(value["schema"] == "cigar.root-peer-reply.v1" and value["nonce"] == nonce
                       and value["request_sha256"] == hashlib.sha256(body).hexdigest(), "OriginalRootReplyBindingRequired")
        end = min(end, bridge.ns(value["original_deadline_ns"]) / 1000000000)
        inventory.deadline(end)
        actual = bridge.identity_fields(observer.observe(credentials[0], original_deadline=end))
        bridge.require(actual == root_identity and transport.peer_identity(connection) == credentials
                       and transport.socket_path_pin(path) == socket_pin, "OriginalRootIdentityChanged")
        proof = bridge.decode(value["payload"].encode("ascii") + b"\n")
        bridge.descriptor(proof)
        record = replay.read(proof, end)
        original = bridge.identity_fields(observer.observe(child_pid, original_deadline=end))
        bridge.require(record["case"] == case and record["role"] == "native-initial" and record["role_ordinal"] == ordinal
                       and record["released"] is True and record["request"]["child"] == original
                       and record["request"]["case"] == case and record["request"]["role"] == "native-initial"
                       and record["request"]["ordinal"] == ordinal and record["request"]["nonce"] == nonce,
                       "RetainedOriginalProtocolProofRequired")
        relationship = lineage.observe_lineage(child_pid, actor["pid"], original_deadline=end)
        bridge.require(bridge.identity_fields(relationship["child"]) == original
                       and bridge.identity_fields(relationship["parent"]) == actor,
                       "OriginalDelegateProtocolParentRequired")
        inventory.deadline(end)
        ack = {"schema": "cigar.root-peer-ack.v1", "nonce": nonce,
               "request_sha256": value["request_sha256"],
               "response_sha256": hashlib.sha256(reply).hexdigest(),
               "original_deadline_ns": value["original_deadline_ns"]}
        ack_body = bridge.canonical(ack)
        connection.settimeout(transport.remaining(end))
        connection.sendall(ack_body)
        connection.shutdown(socket.SHUT_WR)
        completion_body = bytearray()
        while b"\n" not in completion_body:
            connection.settimeout(transport.remaining(end))
            chunk = connection.recv(min(4096, transport.LIMIT + 1 - len(completion_body)))
            bridge.require(bool(chunk), "OriginalRootCompletionEOF")
            completion_body.extend(chunk)
            bridge.require(len(completion_body) <= transport.LIMIT, "OriginalRootCompletionBound")
        bridge.require(completion_body.endswith(b"\n") and completion_body.count(b"\n") == 1,
                       "OriginalRootCompletionTrailingBytes")
        completion = bridge.decode(bytes(completion_body))
        expected_completion = dict(ack, schema="cigar.root-peer-complete.v1",
                                   ack_sha256=hashlib.sha256(ack_body).hexdigest())
        bridge.require(completion == expected_completion, "OriginalRootCompletionBindingRequired")
        connection.settimeout(transport.remaining(end))
        bridge.require(connection.recv(1) == b"", "OriginalRootCompletionTrailingBytes")
        inventory.deadline(end)
        return {"proof": proof, "child": original, "case": case, "ordinal": ordinal,
                "original_deadline_ns": value["original_deadline_ns"], "verified_ns": str(time.monotonic_ns()),
                "request_sha256": value["request_sha256"], "response_sha256": ack["response_sha256"],
                "ack_sha256": expected_completion["ack_sha256"], "completion": completion}


def main() -> None:
    bridge.require(sys.platform in ("darwin", "linux"), "NativeDelegatePlatformUnsupported")
    body = sys.stdin.buffer.read(bridge.LIMIT + 1)
    bridge.require(len(body) <= bridge.LIMIT, "NodeDelegateInputBound")
    request = bridge.decode(body)
    inventory.closed(request, {"schema", "socket", "socket_pin", "root_identity", "nonce", "case",
                               "child_pid", "actor_pid", "ordinal", "original_deadline_ns"})
    bridge.require(request["schema"] == "cigar.native-delegate-request.v1", "NodeDelegateProfileRequired")
    end = bridge.caller_deadline(bridge.ns(request["original_deadline_ns"]) / 1000000000)
    inventory.integer(request["actor_pid"], 1, 2**31 - 1)
    bridge.require(os.getppid() == request["actor_pid"], "OriginalDelegateParentRequired")
    actor = bridge.identity_fields(observer.observe(request["actor_pid"], original_deadline=end))
    admission = request_delegate(Path(request["socket"]), tuple(request["socket_pin"]), request["root_identity"],
                                 request["nonce"], request["case"], request["child_pid"], actor,
                                 request["ordinal"], end=end)
    record = replay.read(admission["proof"], end)
    # This origin is ROOT-authenticated exchange output, never a request-selected key.
    public = {"schema": "cigar.root-native-delegated-bootstrap.v1", "bootstrap": record["bootstrap"],
              "policy_pin": record["policy_pin"], "policy": record["policy"], "request": record["request"],
              "envelope": record["envelope"], "native_release": record["native_release"], "admission": admission,
              "root_identity": request["root_identity"], "delegate": bridge.identity_fields(
                  observer.observe(os.getpid(), original_deadline=end))}
    inventory.deadline(end)
    sys.stdout.buffer.write(bridge.canonical(public))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
