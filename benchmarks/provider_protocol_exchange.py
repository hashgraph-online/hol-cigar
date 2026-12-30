"""ROOT guardian reservation and real nested protocol signing, diagnostic only.

Keys/prerequisite pins/ledger remain ROOT-owned. This route does not establish
publisher authenticity, physical isolation, or full-study role completeness.
"""
from __future__ import annotations

import os
import hashlib
import math
import json
from pathlib import Path
import socket
import subprocess
import time
import threading
from typing import Any, Callable, TypeVar

import durable_update_ownership as ownership
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_inventory as inventory
import provider_lineage as lineage
import provider_launch_transport as transport
import provider_process as observer
import provider_signed_bridge as bridge


_PROTOCOL_STAGES = frozenset({"derive", "open", "peer", "observe-before", "authorize", "observe-after", "actor", "lineage", "exchange", "output"})
_ProtocolValue = TypeVar("_ProtocolValue")

class ProtocolChronology:
    """Bounded diagnostics; never deadline or admission authority."""
    def __init__(self, scope: str, sink: Callable[[bytes, float], None] | None = None) -> None:
        if scope not in {"root", "open", "admit"}:
            raise ValueError("ProtocolDiagnosticScope")
        self.scope, self.sink = scope, sink
        self.events: list[dict[str, Any]] = []
        self.secondary: list[str] = []
        self.bytes = 0

    def event(self, label: str, boundary: str, end: float) -> None:
        try:
            if label not in _PROTOCOL_STAGES or boundary not in {"start", "finish", "error"}:
                raise ValueError("ProtocolDiagnosticLabel")
            row = {"p": self.scope, "q": len(self.events), "s": label, "b": boundary,
                   "t": str(time.monotonic_ns()), "e": str(int(end * 10**9))}
            raw = b"@pc " + bridge.canonical(row)
            if len(self.events) >= 32 or self.bytes + len(raw) > 4096:
                raise ValueError("ProtocolDiagnosticBound")
            self.events.append(row)
            self.bytes += len(raw)
            if self.sink is not None:
                self.sink(raw, end)
        except BaseException as diagnostic:
            if len(self.secondary) < 32:
                self.secondary.append(type(diagnostic).__name__[:64])

    def run(self, label: str, end: float, call: Callable[[], _ProtocolValue]) -> _ProtocolValue:
        self.event(label, "start", end)
        try:
            result = call()
        except BaseException:
            self.event(label, "error", end)
            raise
        self.event(label, "finish", end)
        return result

    def receipt(self) -> dict[str, Any]:
        return {"schema": "cigar.protocol-chronology.v1", "events": self.events,
                "diagnostic_bytes": self.bytes, "secondary_error_classes": self.secondary}


def protocol_stderr(raw: bytes, end: float) -> None:
    inventory.deadline(end)
    original = os.get_blocking(2)
    try:
        os.set_blocking(2, False)
        if os.write(2, raw) != len(raw):
            raise ValueError("ProtocolDiagnosticPartialWrite")
    finally:
        os.set_blocking(2, original)


def canonical_text(value: Any) -> str:
    """Embed canonical JSON as printable frame payload; outer frame owns its LF."""
    return bridge.canonical(value)[:-1].decode("ascii")


class RootGuardianReservation:
    """ROOT retains guardian Popen; guardian, never ROOT, owns actor Popen."""
    def __init__(self, guardian: subprocess.Popen[bytes], birth: dict[str, Any],
                 admitted_actor: dict[str, Any], actor_proof: dict[str, Any], *, end: float,
                 workflow_deadline: float) -> None:
        bridge.require(isinstance(guardian, subprocess.Popen) and guardian.returncode is None,
                       "OriginalGuardianHandleRequired")
        bridge.descriptor(actor_proof)
        self.guardian = guardian
        self.birth = bridge.decode(bridge.canonical(birth))
        self.actor = bridge.identity_fields(admitted_actor)
        command_sha256 = hashlib.sha256(ownership.control_encoded({"command": self.actor["argv"]})).hexdigest()
        ownership.validate_birth(birth, guardian.pid, command_sha256)
        bridge.require(type(workflow_deadline) in (int, float) and math.isfinite(workflow_deadline) and workflow_deadline >= end,
                       "RootOriginalWorkflowDeadlineRequired")
        self.workflow_deadline = workflow_deadline
        self.actor_proof = bridge.decode(bridge.canonical(actor_proof))
        bridge.require(self.actor["pid"] == birth["actor_pid"], "OriginalGuardianActorJoinRequired")
        self.guardian_identity = bridge.identity_fields(observer.observe(guardian.pid, original_deadline=end))
        self.validate(end)

    def validate(self, end: float) -> None:
        inventory.deadline(end)
        bridge.require(end <= self.workflow_deadline, "OriginalActorWorkflowDeadlineRequired")
        bridge.require(self.guardian.returncode is None, "OriginalGuardianAlreadyReaped")
        state = os.waitid(os.P_PID, self.guardian.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        bridge.require(state is None, "OriginalGuardianNotLiveReserved")
        actual = lineage.observe_lineage(self.actor["pid"], self.guardian.pid, original_deadline=end)
        bridge.require(bridge.identity_fields(actual["child"]) == self.actor
                       and bridge.identity_fields(actual["parent"]) == self.guardian_identity,
                       "OriginalGuardianActorReservationChanged")
        inventory.deadline(end)


    def observe_descendant(self, pid: int, end: float) -> dict[str, Any]:
        """Fresh owned reservation and descendant chain at this exact boundary."""
        inventory.deadline(end)
        bridge.require(end <= self.workflow_deadline, "OriginalActorWorkflowDeadlineRequired")
        bridge.require(self.guardian.returncode is None, "OriginalGuardianAlreadyReaped")
        state = os.waitid(os.P_PID, self.guardian.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        bridge.require(state is None, "OriginalGuardianNotLiveReserved")
        descendant, actual = lineage.observe_chain(pid, self.actor["pid"], self.guardian.pid,
                                                   original_deadline=end)
        bridge.require(bridge.identity_fields(actual["child"]) == self.actor
                       and bridge.identity_fields(actual["parent"]) == self.guardian_identity,
                       "OriginalGuardianActorReservationChanged")
        bridge.require(self.guardian.returncode is None, "OriginalGuardianAlreadyReaped")
        state = os.waitid(os.P_PID, self.guardian.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        bridge.require(state is None, "OriginalGuardianNotLiveReserved")
        inventory.deadline(end)
        return descendant


class RootProtocolHandler:
    """Registration-derived argv/ordinal, authenticated peer, fresh real child."""
    def __init__(self, *, reservation: RootGuardianReservation, ledger: gates.ActorGateLedger,
                 case: str, ordinal: int, command: list[str], executable: dict[str, Any],
                 inventories: list[dict[str, Any]], chronology: ProtocolChronology | None = None) -> None:
        bridge.require(type(reservation) is RootGuardianReservation and type(ledger) is gates.ActorGateLedger,
                       "RootOriginalReservationAndLedgerRequired")
        bridge.checksum(case)
        inventory.integer(ordinal, 0, 512)
        bridge.descriptor(executable)
        bridge.require(type(command) is list and command and command[0] == executable["path"]
                       and all(type(item) is str and item and len(item) <= 8192 for item in command),
                       "RootRegisteredProtocolCommandRequired")
        self.chronology = chronology
        self.reservation, self.ledger = reservation, ledger
        matches = [record for record, pin in zip(ledger.records, ledger.record_pins)
                   if pin == reservation.actor_proof and record.get("released") is True
                   and record.get("role") == "actor" and record.get("case") == case]
        bridge.require(len(matches) == 1 and matches[0]["request"]["child"] == reservation.actor,
                       "PreviouslyRootAdmittedOriginalActorRequired")
        self.case, self.ordinal = case, ordinal
        self.command = list(command)
        self.executable = bridge.decode(bridge.canonical(executable))
        self.inventories = bridge.decode(bridge.canonical(inventories))

    def _measured(self, label: str, end: float, call: Callable[[], _ProtocolValue]) -> _ProtocolValue:
        return call() if self.chronology is None else self.chronology.run(label, end, call)

    def __call__(self, frame: dict[str, Any], end: float) -> str:
        inventory.deadline(end)
        request = bridge.decode(frame["payload"].encode("ascii") + b"\n")
        inventory.closed(request, {"schema", "case", "child_pid", "ordinal"})
        bridge.require(request["schema"] == "cigar.original-protocol-launch.v1"
                       and type(request["ordinal"]) is int and request["ordinal"] == self.ordinal,
                       "RootRegisteredProtocolOrdinalRequired")
        bridge.require(request["case"] == self.case, "RootRegisteredProtocolCaseRequired")
        inventory.integer(request["child_pid"], 1, 2**31 - 1)
        child = self._measured("observe-before", end, lambda: self.reservation.observe_descendant(request["child_pid"], end))
        expected = bridge.identity_fields(child["child"])
        bridge.require(bridge.identity_fields(child["parent"]) == self.reservation.actor
                       and expected["argv"] == self.command and expected["executable"] == self.executable,
                       "RootRegisteredOriginalProtocolRequired")
        proof = self._measured("authorize", end, lambda: self.ledger.authorize_role(request["child_pid"], self.reservation.actor["pid"],
            case=self.case, role="protocol", ordinal=self.ordinal, inventories=self.inventories, end=end,
            root_nonce=frame["nonce"]))
        observed = self._measured("observe-after", end, lambda: self.reservation.observe_descendant(request["child_pid"], end))
        bridge.require(bridge.identity_fields(observed["child"]) == expected
                       and bridge.identity_fields(observed["parent"]) == self.reservation.actor,
                       "OriginalProtocolChangedBeforeReply")
        bridge.descriptor(proof)
        inventory.deadline(end)
        return canonical_text(proof)


def request_protocol(path: Path, socket_pin: tuple[int, ...], root_identity: dict[str, Any],
                     nonce: str, case: str, child: subprocess.Popen[bytes], ordinal: int, *, end: float) -> dict[str, Any]:
    """Actor keeps original child reserved; receives public proof only, no key."""
    end = bridge.caller_deadline(end)
    bridge.checksum(nonce)
    bridge.checksum(case)
    inventory.integer(ordinal, 0, 512)
    bridge.require(isinstance(child, subprocess.Popen) and child.returncode is None, "OriginalProtocolHandleRequired")
    state = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    bridge.require(state is None, "OriginalProtocolNotLiveReserved")
    root_identity = bridge.identity_fields(root_identity)
    bridge.require(transport.socket_path_pin(path) == socket_pin, "OriginalRootSocketReplaced")
    request = {"schema": "cigar.root-peer-frame.v1", "nonce": nonce,
        "payload": canonical_text({"schema": "cigar.original-protocol-launch.v1",
                                   "case": case, "child_pid": child.pid, "ordinal": ordinal})}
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
        original = bridge.identity_fields(observer.observe(child.pid, original_deadline=end))
        bridge.require(record["case"] == case and record["role"] == "protocol" and record["role_ordinal"] == ordinal
                       and record["released"] is True and record["request"]["child"] == original
                       and record["request"]["case"] == case and record["request"]["role"] == "protocol"
                       and record["request"]["ordinal"] == ordinal and record["request"]["nonce"] == nonce,
                       "RetainedOriginalProtocolProofRequired")
        bridge.require(child.returncode is None and os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                       "OriginalProtocolReservationChanged")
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


def begin_protocol_input(child: subprocess.Popen[bytes], admission: dict[str, Any], body: bytes) -> int:
    """First operational byte is delivered only after authenticated ROOT proof."""
    end = bridge.ns(admission["original_deadline_ns"]) / 1000000000
    inventory.deadline(end)
    bridge.require(type(body) is bytes and body and child.returncode is None and child.stdin is not None,
                   "OriginalProtocolInputRequired")
    stream = child.stdin
    if stream is None:
        raise ValueError("OriginalProtocolInputRequired")
    bridge.require(child.pid == admission["child"]["pid"]
                   and observer.ProcessObserver().birth(child.pid) == admission["child"]["birth"],
                   "OriginalProtocolInputReservationChanged")
    bridge.require(os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                   "OriginalProtocolNotLiveReserved")
    import selectors
    with selectors.DefaultSelector() as selected:
        selected.register(stream, selectors.EVENT_WRITE)
        bridge.require(bool(selected.select(transport.remaining(end))), "OriginalProtocolInputDeadline")
        before = time.monotonic_ns()
        bridge.require(before >= bridge.ns(admission["verified_ns"]), "OriginalProofBeforeInputRequired")
        inventory.deadline(end)
        written = os.write(stream.fileno(), body[:1])
        bridge.require(written == 1, "OriginalProtocolInitialInputRequired")
        return before


class RootProtocolRoute:
    """First Python protocol diagnostic connected to controller.run_execution.

    One original role window opens before actor input. A second same-ordinal
    exchange is allowed solely to expose replay refusal within that same window.
    General 512-role sequencing and Node proxy identity remain unconnected.
    """
    def __init__(self, ledger: gates.ActorGateLedger, server: transport.RootPeerTransport) -> None:
        bridge.require(type(ledger) is gates.ActorGateLedger and type(server) is transport.RootPeerTransport,
                       "RootOwnedProtocolRouteRequired")
        self.ledger, self.server = ledger, server
        self.thread: threading.Thread | None = None
        self.errors: list[BaseException] = []
        self.failure_diagnostics: list[dict[str, Any]] = []
        self.exchanges: list[dict[str, Any]] = []
        self.reservation: RootGuardianReservation | None = None

    def reserve(self, guardian: subprocess.Popen[bytes], birth: dict[str, Any], proof: dict[str, Any],
                actor_end: float, workflow_end: float) -> None:
        bridge.require(self.thread is None, "OriginalProtocolRouteAlreadyReserved")
        registration = replay.read(self.ledger.registration, actor_end)
        bridge.require(registration["schema"] == "cigar.signed-protocol-diagnostic.v1", "RootProtocolDiagnosticRequired")
        matches = [record for record, pin in zip(self.ledger.records, self.ledger.record_pins)
                   if pin == proof and record.get("role") == "actor" and record.get("released") is True]
        bridge.require(len(matches) == 1, "PreviouslyRootAdmittedOriginalActorRequired")
        expected = matches[0]["request"]["child"]
        self.reservation = RootGuardianReservation(guardian, birth, expected, proof, end=actor_end,
                                                  workflow_deadline=workflow_end)
        specifications = registration["payload"]["protocols"]
        bridge.require(type(specifications) is list and 1 <= len(specifications) <= 2,
                       "FirstProtocolDiagnosticWindowRequired")
        handlers: list[tuple[str, RootProtocolHandler]] = []
        for specification in specifications:
            inventory.closed(specification, {"ordinal", "command", "executable", "nonce"})
            bridge.require(specification["ordinal"] == 0 and type(specification["ordinal"]) is int,
                           "FirstProtocolDiagnosticOrdinalRequired")
            bridge.checksum(specification["nonce"])
            handlers.append((specification["nonce"], RootProtocolHandler(reservation=self.reservation,
                ledger=self.ledger, case=registration["case"], ordinal=0, command=specification["command"],
                executable=specification["executable"], inventories=registration["inventories"])))
        # This ROOT deadline is fixed before any actor IO thread/work starts.
        original_role_end = min(time.monotonic() + 5, workflow_end)
        def serve() -> None:
            try:
                for nonce, handler in handlers:
                    self.server.exchange(expected, nonce, original_deadline=original_role_end, handler=handler)
                    bridge.require(self.server.last_exchange is not None, "OriginalExchangeReceiptRequired")
                    self.exchanges.append(bridge.decode(bridge.canonical(self.server.last_exchange)))
            except BaseException as error:
                self.errors.append(error)
        self.thread = threading.Thread(target=serve)
        self.thread.start()
        inventory.deadline(actor_end)

    def finish(self) -> None:
        if self.thread is not None:
            self.thread.join(5)
            bridge.require(not self.thread.is_alive(), "OriginalRootProtocolThreadUnjoined")

    def retain(self, directory: Path) -> dict[str, Any]:
        """Independent postmortem scope; never admits or releases missing work."""
        end = bridge.caller_deadline(None)
        failures: list[dict[str, Any]] = []
        for ordinal, error in enumerate(self.errors):
            failure: dict[str, Any] = {"class": type(error).__name__, "error": str(error)[:256]}
            if isinstance(error, bridge.OwnedFailure):
                streams = {}
                for name, body in (("stdout", error.stdout), ("stderr", error.stderr)):
                    bridge.require(len(body) <= bridge.LIMIT, "OriginalProtocolFailureStreamBound")
                    path = directory / f"protocol-failure-{ordinal}.{name}"
                    inventory.deadline(end)
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(body)
                    streams[name] = bridge.binding(path, end)
                failure.update(receipt=error.receipt, streams=streams)
            failures.append(failure)
        evidence: dict[str, Any] = {"schema": "cigar.root-protocol-diagnostic-evidence.v1",
            "exchanges": self.exchanges, "failures": failures, "acceptance_authenticated": False}
        if self.failure_diagnostics:
            evidence["failure_diagnostics"] = self.failure_diagnostics
        body = json.dumps(evidence, sort_keys=True, allow_nan=False).encode() + b"\n"
        bridge.require(len(body) <= bridge.LIMIT, "ProtocolDiagnosticEvidenceBound")
        path = directory / "root-protocol-evidence.json"
        inventory.deadline(end)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
        return bridge.binding(path, end)
