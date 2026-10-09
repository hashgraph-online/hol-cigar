"""Owned kernel-peer transport; actual Node verifies before ROOT ACK. No worker proxy."""
from __future__ import annotations
import hashlib
import math
import os
from pathlib import Path
import selectors
import socket
import sys
import time
from typing import Any
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import provider_actor_replay as replay
import provider_inventory as inventory
import provider_launch_transport as transport
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
from provider_study_first_init import FirstInitChronology, checked_bootstrap, selected_role

def diagnostic_stderr(raw: bytes, end: float) -> None:
    # One atomic-sized nonblocking attempt; no waiting/retry/new diagnostic clock.
    if len(raw) > 4096 or time.monotonic() >= end:
        raise ValueError("FirstInitDiagnosticDeadline")
    blocking = os.get_blocking(2)
    os.set_blocking(2, False)
    try:
        if os.write(2, raw) != len(raw):
            raise ValueError("FirstInitDiagnosticPartialWrite")
    finally:
        os.set_blocking(2, blocking)

def pipe_line(end: float) -> bytes:
    raw = bytearray()
    with selectors.DefaultSelector() as selected:
        selected.register(0, selectors.EVENT_READ)
        while b"\n" not in raw:
            bridge.require(bool(selected.select(transport.remaining(end))), "NodeFirstInitPipeDeadline")
            chunk = os.read(0, min(4096, bridge.LIMIT + 1 - len(raw)))
            bridge.require(bool(chunk), "NodeFirstInitPipeEOF")
            raw.extend(chunk)
            bridge.require(len(raw) <= bridge.LIMIT, "NodeFirstInitPipeBound")
    bridge.require(raw.endswith(b"\n") and raw.count(b"\n") == 1, "NodeFirstInitPipeTrailing")
    return bytes(raw)

def pipe_write(raw: bytes, end: float) -> None:
    bridge.require(len(raw) <= bridge.LIMIT, "NodeFirstInitPipeBound")
    original = os.get_blocking(1)
    os.set_blocking(1, False)
    try:
        with selectors.DefaultSelector() as selected:
            selected.register(1, selectors.EVENT_WRITE)
            offset = 0
            while offset < len(raw):
                bridge.require(bool(selected.select(transport.remaining(end))), "NodeFirstInitPipeDeadline")
                try:
                    offset += os.write(1, raw[offset:])
                except BlockingIOError:
                    continue
                inventory.deadline(end)
    finally:
        os.set_blocking(1, original)

def exchange(bootstrap: dict[str, Any], *, phase: str, end: float,
             child_pid: int | None = None, chronology: FirstInitChronology) -> dict[str, Any]:
    end = bridge.caller_deadline(end)
    bridge.require(phase in {"open", "admit"}, "RootStudyClosedPhaseRequired")
    nonce = bootstrap["open_nonce"] if phase == "open" else bootstrap["nonce"]
    bridge.checksum(nonce)
    root = bridge.identity_fields(bootstrap["root_identity"])
    path = Path(bootstrap["socket"])
    socket_pin = tuple(bootstrap["socket_pin"])
    request: dict[str, Any] = {"schema": "cigar.study-first-init-open.v1", "case": bootstrap["case"], "original_deadline_ns": str(int(end * 10**9))}
    if phase == "admit":
        bridge.require(type(child_pid) is int, "RootStudyOriginalMonitorPIDRequired")
        if child_pid is None:
            raise ValueError("RootStudyOriginalMonitorPIDRequired")
        inventory.integer(child_pid, 1, 2**31 - 1)
        request = {"schema": "cigar.original-study-first-init-launch.v1", "case": bootstrap["case"],
                   "child_pid": child_pid, "ordinal": 0}
    frame = {"schema": "cigar.root-peer-frame.v1", "nonce": nonce,
             "payload": protocol.canonical_text(request)}
    body = bridge.canonical(frame)
    bridge.require(transport.socket_path_pin(path) == socket_pin, "OriginalRootSocketReplaced")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(transport.remaining(end))
        connection.connect(str(path))
        credentials = transport.peer_identity(connection)

        def original_root() -> None:
            bridge.require(credentials[0] == root["pid"] and transport.peer_identity(connection) == credentials
                           and bridge.identity_fields(observer.observe(root["pid"], original_deadline=end)) == root
                           and transport.socket_path_pin(path) == socket_pin, "RootStudyOriginalRootPeerRequired")

        def line() -> bytes:
            raw = bytearray()
            while b"\n" not in raw:
                connection.settimeout(transport.remaining(end))
                chunk = connection.recv(min(4096, bridge.LIMIT + 1 - len(raw)))
                bridge.require(bool(chunk), "RootStudyReplyEOF")
                raw.extend(chunk)
                bridge.require(len(raw) <= bridge.LIMIT, "RootStudyReplyBound")
            bridge.require(raw.endswith(b"\n") and raw.count(b"\n") == 1, "RootStudyReplyTrailingBytes")
            return bytes(raw)

        chronology.run("root-pre", end, original_root)
        connection.settimeout(transport.remaining(end))
        connection.sendall(body)
        reply_raw = chronology.run("reply", end, line)
        reply = bridge.decode(reply_raw)
        inventory.closed(reply, {"schema", "nonce", "request_sha256", "original_deadline_ns", "payload"})
        bridge.require(reply["schema"] == "cigar.root-peer-reply.v1" and reply["nonce"] == nonce
                       and reply["request_sha256"] == hashlib.sha256(body).hexdigest(), "RootStudyReplyBindingRequired")
        end = min(end, bridge.ns(reply["original_deadline_ns"]) / 1_000_000_000)
        inventory.deadline(end)
        chronology.run("root-post", end, original_root)  # Connection stays live until authenticated ACK.
        payload = bridge.decode(reply["payload"].encode("ascii") + b"\n")
        public: dict[str, Any] = {}
        if phase == "open":
            inventory.closed(payload, {"schema", "case", "nonce", "original_deadline_ns"})
            bridge.require(payload["schema"] == "cigar.study-first-init-window.v1" and payload["case"] == bootstrap["case"]
                           and payload["nonce"] == bootstrap["nonce"]
                           and bridge.ns(payload["original_deadline_ns"]) <= bridge.ns(reply["original_deadline_ns"]),
                           "RootStudyOriginalWindowRequired")
            end = min(end, bridge.ns(payload["original_deadline_ns"]) / 10**9)
        else:
            bridge.descriptor(payload)
            record = replay.read(payload, end)
            assert child_pid is not None  # Validated plain integer in the admit phase above.
            actual = bridge.identity_fields(chronology.run("worker", end, lambda: observer.observe(child_pid, original_deadline=end)))
            signed = record["request"]
            bridge.require(record["released"] is True and record["case"] == bootstrap["case"]
                           and record["role"] == selected_role(bootstrap) and record["role_ordinal"] == 0
                           and signed["registration"] == bootstrap["execution_registration"]
                           and signed["child"] == actual and actual["argv"] == bootstrap["worker_command"]
                           and actual["executable"] == bootstrap["worker"]
                           and signed["role"] == selected_role(bootstrap) and signed["ordinal"] == 0
                           and signed["case"] == bootstrap["case"] and signed["nonce"] == nonce,
                           "RootStudyOriginalMonitorProofRequired")
            public = {"bootstrap": record["bootstrap"], "policy_pin": record["policy_pin"],
                      "policy": record["policy"], "request": signed, "envelope": record["envelope"], "proof": payload}
            node = record["policy"]["node"]
            program = next(pin for pin in bootstrap["sources"]
                           if Path(pin["path"]).name == "provider_recorded_verify.mjs")
            packet = bridge.canonical({"schema": "cigar.recorded-signature-replay.v1",
                "envelope": record["envelope"], "request": signed,
                "public_spki": record["bootstrap"]["public_spki"],
                "policy_sha256": record["bootstrap"]["policy_sha256"],
                "key_sha256": record["bootstrap"]["key_sha256"], "now_ns": str(time.monotonic_ns()),
                "expected_node": node, "expected_verifier": program})
            output, receipt = chronology.run("signature", end, lambda: bridge.run_capsule(node, program, bridge.load_capsule(program, end),
                                                packet, timeout=end - time.monotonic()))
            verified = bridge.decode(output)
            inventory.closed(verified, {"schema", "scope", "acceptance_enabled", "request_sha256",
                                       "policy_sha256", "key_sha256"})
            bridge.require(verified["schema"] == "cigar.recorded-signature-verified.v1"
                           and verified["scope"] == "signed-observation-only"
                           and verified["acceptance_enabled"] is False
                           and verified["request_sha256"] == hashlib.sha256(bridge.canonical(signed)).hexdigest()
                           and verified["policy_sha256"] == public["bootstrap"]["policy_sha256"]
                           and verified["key_sha256"] == public["bootstrap"]["key_sha256"],
                           "RootStudyLocalSignatureReplyRequired")
            public["local_verifier_receipt"] = receipt
        chronology.event("offer-peer", "start", end)
        offered = {"schema": "cigar.node-first-init-offer.v1", "phase": phase, "window": payload,
            "public": public, "root_identity": root, "original_deadline_ns": str(int(end * 10**9)),
            "delegate": bridge.identity_fields(observer.observe(os.getpid(), original_deadline=end)),
            "actor": bridge.identity_fields(observer.observe(os.getppid(), original_deadline=end)),
            "nonce": nonce, "request_sha256": reply["request_sha256"], "response_sha256": hashlib.sha256(reply_raw).hexdigest()}
        chronology.event("offer-peer", "finish", end)
        chronology.run("offer", end, lambda: pipe_write(bridge.canonical(offered), end))
        decision = bridge.decode(chronology.run("decision", end, lambda: pipe_line(end)))
        bridge.require(decision == {"schema": "cigar.node-first-init-local-verified.v1", "nonce": nonce,
            "request_sha256": reply["request_sha256"], "response_sha256": hashlib.sha256(reply_raw).hexdigest(),
            "offer_sha256": hashlib.sha256(bridge.canonical(offered)).hexdigest()}, "FirstInitNodeLocalVerificationRequired")
        chronology.run("root-ack", end, original_root)
        ack = {"schema": "cigar.root-peer-ack.v1", "nonce": nonce,
               "request_sha256": reply["request_sha256"], "response_sha256": hashlib.sha256(reply_raw).hexdigest(),
               "original_deadline_ns": reply["original_deadline_ns"]}
        ack_raw = bridge.canonical(ack)
        connection.settimeout(transport.remaining(end))
        chronology.event("ack", "start", end)
        connection.sendall(ack_raw)
        connection.shutdown(socket.SHUT_WR)
        completion = bridge.decode(line())
        expected = dict(ack, schema="cigar.root-peer-complete.v1", ack_sha256=hashlib.sha256(ack_raw).hexdigest())
        bridge.require(completion == expected, "RootStudyCompletionRequired")
        connection.settimeout(transport.remaining(end))
        bridge.require(connection.recv(1) == b"", "RootStudyCompletionTrailingBytes")
        inventory.deadline(end)
        chronology.event("ack", "finish", end)
        return {"schema": "cigar.study-first-init-client-proof.v1", "phase": phase, "window": payload,
                "public": public, "completion": completion, "root_identity": root,
                "original_deadline_ns": str(int(end * 1_000_000_000)), "root_original_deadline_ns": reply["original_deadline_ns"], "verified_ns": str(time.monotonic_ns())}

def main() -> None:
    bridge.require(sys.argv == [str(Path(__file__).resolve())], "NodeFirstInitDelegateArgumentsRequired")
    # Initial read has the original five-second ceiling; authenticated input may only tighten it.
    end = time.monotonic() + 5
    value = bridge.decode(pipe_line(end))
    inventory.closed(value, {"schema", "bootstrap", "phase", "child_pid", "actor_pid", "original_deadline_ns"})
    bridge.require(value["schema"] == "cigar.node-first-init-delegate-input.v1"
                   and type(value["actor_pid"]) is int and value["actor_pid"] == os.getppid(),
                   "NodeFirstInitOriginalParentRequired")
    end = min(end, math.nextafter(bridge.ns(value["original_deadline_ns"]) / 10**9, -math.inf))
    bootstrap = value["bootstrap"]
    chronology = FirstInitChronology(value["phase"], diagnostic_stderr)
    chronology.run("bootstrap", end, lambda: checked_bootstrap(bootstrap, end))
    expected = bootstrap["node_delegate"]["command"]
    actual = bridge.identity_fields(chronology.run("self", end, lambda: observer.observe(os.getpid(), original_deadline=end)))
    bridge.require(actual["argv"] == expected and actual["executable"] == bootstrap["node_delegate"]["python"],
                   "NodeFirstInitOriginalDelegateRequired")
    result = exchange(bootstrap, phase=value["phase"], child_pid=value["child_pid"], end=end, chronology=chronology)
    pipe_write(bridge.canonical({"schema": "cigar.node-first-init-completed.v1", "proof": result}), end)

if __name__ == "__main__":
    main()
