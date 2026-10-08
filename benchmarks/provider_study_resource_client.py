"""Actor-side ROOT peer authentication; no issuer keys or admission callback."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import subprocess
import time
from typing import Any

import provider_actor_replay as replay
import provider_inventory as inventory
import provider_launch_transport as transport
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge


def exchange(bootstrap: dict[str, Any], *, phase: str, end: float,
             child_pid: int | None = None, verify: bool = True) -> dict[str, Any]:
    end = bridge.caller_deadline(end)
    bridge.require(phase in {"open", "admit"}, "RootStudyClosedPhaseRequired")
    nonce = bootstrap["open_nonce"] if phase == "open" else bootstrap["nonce"]
    bridge.checksum(nonce)
    root = bridge.identity_fields(bootstrap["root_identity"])
    path = Path(bootstrap["socket"])
    socket_pin = tuple(bootstrap["socket_pin"])
    request: dict[str, Any] = {"schema": "cigar.study-monitor-open.v1", "case": bootstrap["case"]}
    if phase == "admit":
        bridge.require(type(child_pid) is int, "RootStudyOriginalMonitorPIDRequired")
        if child_pid is None:
            raise ValueError("RootStudyOriginalMonitorPIDRequired")
        inventory.integer(child_pid, 1, 2**31 - 1)
        request = {"schema": "cigar.original-study-monitor-launch.v1", "case": bootstrap["case"],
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

        original_root()
        connection.settimeout(transport.remaining(end))
        connection.sendall(body)
        reply_raw = line()
        reply = bridge.decode(reply_raw)
        inventory.closed(reply, {"schema", "nonce", "request_sha256", "original_deadline_ns", "payload"})
        bridge.require(reply["schema"] == "cigar.root-peer-reply.v1" and reply["nonce"] == nonce
                       and reply["request_sha256"] == hashlib.sha256(body).hexdigest(), "RootStudyReplyBindingRequired")
        end = min(end, bridge.ns(reply["original_deadline_ns"]) / 1_000_000_000)
        inventory.deadline(end)
        original_root()  # Connection stays live until authenticated ACK.
        payload = bridge.decode(reply["payload"].encode("ascii") + b"\n")
        public: dict[str, Any] = {}
        if phase == "open":
            inventory.closed(payload, {"schema", "case", "nonce", "original_deadline_ns"})
            bridge.require(payload == {"schema": "cigar.study-monitor-window.v1", "case": bootstrap["case"],
                                       "nonce": bootstrap["nonce"], "original_deadline_ns": reply["original_deadline_ns"]},
                           "RootStudyOriginalWindowRequired")
        else:
            bridge.descriptor(payload)
            record = replay.read(payload, end)
            assert child_pid is not None  # Validated plain integer in the admit phase above.
            actual = bridge.identity_fields(observer.observe(child_pid, original_deadline=end))
            signed = record["request"]
            bridge.require(record["released"] is True and record["case"] == bootstrap["case"]
                           and record["role"] == "resource-monitor" and record["role_ordinal"] == 0
                           and signed["registration"] == bootstrap["execution_registration"]
                           and signed["child"] == actual and actual["argv"] == bootstrap["monitor_command"]
                           and actual["executable"] == bootstrap["python"]
                           and signed["role"] == "resource-monitor" and signed["ordinal"] == 0
                           and signed["case"] == bootstrap["case"] and signed["nonce"] == nonce,
                           "RootStudyOriginalMonitorProofRequired")
            public = {"bootstrap": record["bootstrap"], "policy_pin": record["policy_pin"],
                      "policy": record["policy"], "request": signed, "envelope": record["envelope"], "proof": payload}
            if verify:
                node = record["policy"]["node"]
                program = next(pin for pin in bootstrap["sources"]
                               if Path(pin["path"]).name == "provider_recorded_verify.mjs")
                packet = bridge.canonical({"schema": "cigar.recorded-signature-replay.v1",
                    "envelope": record["envelope"], "request": signed,
                    "public_spki": record["bootstrap"]["public_spki"],
                    "policy_sha256": record["bootstrap"]["policy_sha256"],
                    "key_sha256": record["bootstrap"]["key_sha256"], "now_ns": str(time.monotonic_ns()),
                    "expected_node": node, "expected_verifier": program})
                output, receipt = bridge.run_capsule(node, program, bridge.load_capsule(program, end),
                                                    packet, timeout=end - time.monotonic())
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
        ack = {"schema": "cigar.root-peer-ack.v1", "nonce": nonce,
               "request_sha256": reply["request_sha256"], "response_sha256": hashlib.sha256(reply_raw).hexdigest(),
               "original_deadline_ns": reply["original_deadline_ns"]}
        ack_raw = bridge.canonical(ack)
        connection.settimeout(transport.remaining(end))
        connection.sendall(ack_raw)
        connection.shutdown(socket.SHUT_WR)
        completion = bridge.decode(line())
        expected = dict(ack, schema="cigar.root-peer-complete.v1", ack_sha256=hashlib.sha256(ack_raw).hexdigest())
        bridge.require(completion == expected, "RootStudyCompletionRequired")
        connection.settimeout(transport.remaining(end))
        bridge.require(connection.recv(1) == b"", "RootStudyCompletionTrailingBytes")
        inventory.deadline(end)
        return {"schema": "cigar.study-monitor-client-proof.v1", "phase": phase, "window": payload,
                "public": public, "completion": completion, "root_identity": root,
                "original_deadline_ns": str(int(end * 1_000_000_000)), "root_original_deadline_ns": reply["original_deadline_ns"], "verified_ns": str(time.monotonic_ns())}


def open_window(bootstrap: dict[str, Any]) -> dict[str, Any]:
    return exchange(bootstrap, phase="open", end=time.monotonic() + 5)


def admit_monitor(bootstrap: dict[str, Any], child: subprocess.Popen[bytes], end: float,
                  directory: Path) -> dict[str, Any]:
    bridge.require(isinstance(child, subprocess.Popen) and child.returncode is None,
                   "RootStudyOriginalMonitorHandleRequired")
    bridge.require(os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                   "RootStudyOriginalMonitorLiveRequired")
    try:
        value = exchange(bootstrap, phase="admit", child_pid=child.pid, end=end)
        bridge.require(child.returncode is None
                       and os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                       "RootStudyMonitorReservationChanged")
        from provider_actor_gate import publish
        publish(directory / "study-monitor-admission.json", value, original_deadline=end)
        return value
    except bridge.OwnedFailure as error:
        # Independent postmortem budget, never renewed authority or replaced error.
        postmortem_end = time.monotonic() + 5
        try:
            streams = {}
            for name, raw in (("stdout", error.stdout), ("stderr", error.stderr)):
                path = directory / f"study-monitor-verifier-{name}.raw"
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw[:bridge.LIMIT])
                streams[name] = bridge.binding(path, postmortem_end)
            from provider_actor_gate import publish
            publish(directory / "study-monitor-verifier-failure.json",
                    {"receipt": error.receipt, "streams": streams}, original_deadline=postmortem_end)
        except BaseException as secondary:
            setattr(error, "study_receipt_error_class", type(secondary).__name__)
        raise
