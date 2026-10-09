"""ROOT release before the original broker Init frame, never before process startup.

The original SDK/worker bytes and returned Popen handle are preserved. This route
uses separately pinned original Node-owned transport for the Node route.
"""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import selectors
import socket
import subprocess
import threading
import time
from typing import Any, Callable, TypeVar, cast

import provider_actor_replay as replay
import provider_inventory as inventory
import provider_launch_transport as transport
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge

ORIGINAL_POPEN = subprocess.Popen
_StageValue = TypeVar("_StageValue")
FIRST_INIT_STAGE_LABELS = frozenset(['bootstrap', 'self', 'root-pre', 'reply', 'root-post', 'worker', 'signature', 'offer-peer', 'offer', 'decision', 'root-ack', 'ack', 'derive', 'open-check', 'reserve', 'before-child', 'authorize', 'after-child'])

class FirstInitChronology:
    """Diagnostic calls only; original operation and end remain authoritative."""
    def __init__(self, phase: str, sink: Callable[[bytes, float], None] | None = None) -> None:
        if phase not in {"root", "open", "admit"}:
            raise ValueError("FirstInitDiagnosticPhase")
        self.phase = phase
        self.sink = sink
        self.events: list[dict[str, Any]] = []
        self.secondary: list[str] = []
        self.bytes = 0

    def event(self, label: str, boundary: str, end: float, error: BaseException | None = None) -> None:
        try:
            if label not in FIRST_INIT_STAGE_LABELS or boundary not in {"start", "finish", "error"}:
                raise ValueError("FirstInitDiagnosticLabel")
            row: dict[str, Any] = {"p": self.phase, "q": len(self.events), "s": label,
                "b": boundary, "t": str(time.monotonic_ns()), "e": str(int(end * 10**9))}
            if error is not None:
                row["c"] = type(error).__name__[:64]
            raw = b"@fi " + bridge.canonical(row)
            if len(self.events) >= 32 or self.bytes + len(raw) > 4096:
                raise ValueError("FirstInitDiagnosticBound")
            self.events.append(row)
            self.bytes += len(raw)
            if self.sink is not None:
                self.sink(raw, end)
        except BaseException as diagnostic:
            if len(self.secondary) < 32:
                self.secondary.append(type(diagnostic).__name__[:64])

    def run(self, label: str, end: float, call: Callable[[], _StageValue]) -> _StageValue:
        self.event(label, "start", end)
        try:
            result = call()
        except BaseException as primary:
            self.event(label, "error", end, primary)
            raise
        self.event(label, "finish", end)
        return result

    def receipt(self) -> dict[str, Any]:
        return {"schema": "cigar.first-init-chronology.v1", "events": self.events,
                "secondary_error_classes": self.secondary, "diagnostic_bytes": self.bytes}

PROFILE = "cigar.study-first-init-frame.v1"
REOPEN_PROFILE = "cigar.study-first-init-frame.v2"
NATIVE_ROLES = ("native-initial", "native-maintenance", "native-final")

def selected_role(value: dict[str, Any]) -> str:
    if value.get("schema") == PROFILE:
        return "native-initial"
    bridge.require(value.get("schema") == REOPEN_PROFILE and value.get("role") in NATIVE_ROLES[1:]
                   and type(value.get("ordinal")) is int and value["ordinal"] == 0,
                   "FirstInitFrameRegisteredReopenRoleRequired")
    return cast(str, value["role"])


def checked_bootstrap(value: dict[str, Any], end: float) -> None:
    inventory.closed(value, {"schema", "execution_registration", "case", "socket", "socket_pin",
        "root_identity", "open_nonce", "nonce", "worker", "worker_command", "sources"}
        | ({"role", "ordinal"} if value.get("schema") == REOPEN_PROFILE else set())
        | ({"node_delegate", "node_client"} if "node_delegate" in value else set()))
    role = selected_role(value)
    bridge.require(role in NATIVE_ROLES, "FirstInitFrameProfileRequired")
    bridge.descriptor(value["execution_registration"])
    bridge.descriptor(value["worker"])
    bridge.checksum(value["case"])
    bridge.checksum(value["nonce"])
    bridge.checksum(value["open_nonce"])
    bridge.identity_fields(value["root_identity"])
    bridge.require(value["worker_command"] == [value["worker"]["path"], "--broker"],
                   "OriginalBrokerFirstFrameCommandRequired")
    bridge.require(type(value["sources"]) is list and len(value["sources"]) == (6 if "node_delegate" in value else 2),
                   "FirstInitFrameSourceClosureRequired")
    names = {Path(pin["path"]).name: pin for pin in value["sources"]}
    bridge.require(set(names) == ({"provider_study_first_init.py", "provider_recorded_verify.mjs", "provider_node_first_init.mjs", "provider_node_first_init_delegate.py", "provider_node_protocol_client.mjs", "durable_acceptance_actor.mjs"} if "node_delegate" in value else {"provider_study_first_init.py", "provider_recorded_verify.mjs"}),
                   "FirstInitFrameExactSourceNamesRequired")
    for name, pin in names.items():
        bridge.require(pin["path"] == str(Path(__file__).resolve().with_name(name))
                       and bridge.binding(Path(pin["path"]), end) == pin,
                       "FirstInitFrameSourceDrift")
    bridge.require(bridge.binding(Path(value["worker"]["path"]), end) == value["worker"],
                   "OriginalBrokerExecutableChanged")
    if "node_delegate" in value:
        selected = inventory.closed(value["node_delegate"], {"python", "command", "source"})
        bridge.descriptor(selected["python"])
        bridge.require(selected["source"] == names["provider_node_first_init_delegate.py"]
                       and selected["command"] == [selected["python"]["path"], "-I", "-B", selected["source"]["path"]]
                       and value["node_client"] == names["provider_node_first_init.mjs"], "FirstInitNodeDelegateClosureRequired")
    inventory.deadline(end)


class RootFirstInitFrame:
    """One original five-second window, opened before native spawn by ROOT."""
    def __init__(self, owner: Any, worker: dict[str, Any], sources: list[dict[str, Any]],
                 setup_end: float, *, role: str = "native-initial", node_python: dict[str, Any] | None = None) -> None:
        bridge.require(role in NATIVE_ROLES, "FirstInitFrameRegisteredRoleRequired")
        self.role = role
        self.owner = owner
        bridge.descriptor(worker)
        bridge.require(bridge.binding(Path(worker["path"]), setup_end) == worker,
                       "OriginalBrokerExecutableChanged")
        bridge.require(type(sources) is list and len(sources) == (6 if node_python is not None else 2),
                       "FirstInitFrameSourceClosureRequired")
        source_names = {Path(pin["path"]).name for pin in sources}
        bridge.require(source_names == ({"provider_study_first_init.py", "provider_recorded_verify.mjs", "provider_node_first_init.mjs", "provider_node_first_init_delegate.py", "provider_node_protocol_client.mjs", "durable_acceptance_actor.mjs"} if node_python is not None else {"provider_study_first_init.py", "provider_recorded_verify.mjs"}),
                       "FirstInitFrameExactSourceNamesRequired")
        for pin in sources:
            bridge.require(pin["path"] == str(Path(__file__).resolve().with_name(Path(pin["path"]).name))
                           and bridge.binding(Path(pin["path"]), setup_end) == pin,
                           "FirstInitFrameSourceDrift")
        if node_python is not None:
            bridge.require(bridge.binding(Path(node_python["path"]), setup_end) == node_python, "FirstInitNodePythonChanged")
        created: list[Any] = []
        try:
            self.server = transport.RootPeerTransport(owner.session.socket_directory / (f"i{owner.index:03d}.sock" if role == "native-initial" else f"i{owner.index:03d}-{NATIVE_ROLES.index(role)}.sock"))
            created.append(self.server)
            self.reader, self.writer = socket.socketpair()
            created.extend((self.reader, self.writer))
            self.reader.setblocking(False)
            self.writer.setblocking(False)
        except BaseException as primary:
            cleanup_errors: list[str] = []
            for owned in created:
                try:
                    owned.close()
                except BaseException as secondary:
                    cleanup_errors.append(type(secondary).__name__)
            setattr(primary, "first_init_constructor_cleanup_errors", cleanup_errors)
            raise
        try:
            self.cancelled = threading.Event()
            self.thread: threading.Thread | None = None
            self.done = threading.Event()
            self.errors: list[BaseException] = []
            self.exchanges: list[dict[str, Any]] = []
            self.chronology = FirstInitChronology("root") if node_python is not None else None
            self.bootstrap: dict[str, Any] = {"schema": PROFILE, "execution_registration": owner.ledger.registration,
                "case": owner.case_id, "socket": str(self.server.path), "socket_pin": list(self.server.pin),
                "root_identity": bridge.identity_fields(observer.observe(os.getpid(), original_deadline=setup_end)),
                "open_nonce": os.urandom(32).hex(), "nonce": os.urandom(32).hex(),
                "worker": worker, "worker_command": [worker["path"], "--broker"], "sources": sources}
            if role != "native-initial":
                self.bootstrap.update(schema=REOPEN_PROFILE, role=role, ordinal=0)
            if node_python is not None:
                names = {Path(pin["path"]).name: pin for pin in sources}
                self.bootstrap["node_delegate"] = {"python": node_python, "source": names["provider_node_first_init_delegate.py"],
                    "command": [node_python["path"], "-I", "-B", names["provider_node_first_init_delegate.py"]["path"]]}
                self.bootstrap["node_client"] = names["provider_node_first_init.mjs"]
            checked_bootstrap(self.bootstrap, setup_end)
        except BaseException as primary:
            cleanup_errors = []
            for owned in created:
                try:
                    owned.close()
                except BaseException as secondary:
                    cleanup_errors.append(type(secondary).__name__)
            setattr(primary, "first_init_constructor_cleanup_errors", cleanup_errors)
            raise

    def reserve(self, reservation: protocol.RootGuardianReservation, workflow_end: float) -> None:
        bridge.require(self.thread is None, "FirstInitFrameAlreadyReserved")
        def measured(label: str, end: float, call: Callable[[], _StageValue]) -> _StageValue:
            return call() if self.chronology is None else self.chronology.run(label, end, call)
        def serve() -> None:
            try:
                with selectors.DefaultSelector() as selected:
                    selected.register(self.server.listener, selectors.EVENT_READ, "request")
                    selected.register(self.reader, selectors.EVENT_READ, "cancel")
                    ready = selected.select(max(0, workflow_end - time.monotonic()))
                    if self.cancelled.is_set() or any(key.data == "cancel" for key, _ in ready):
                        return
                    bridge.require(bool(ready), "FirstInitFrameWorkflowDeadline")
                end = min(time.monotonic() + 5, workflow_end)
                def opened(frame: dict[str, Any], actual_end: float) -> str:
                    value = bridge.decode(frame["payload"].encode("ascii") + b"\n")
                    nonlocal end
                    if "node_delegate" in self.bootstrap:
                        inventory.closed(value, {"schema", "case", "original_deadline_ns"})
                        bridge.require(value["schema"] == "cigar.study-first-init-open.v1" and value["case"] == self.owner.case_id,
                                       "FirstInitFrameOriginalOpenRequired")
                        caller_end = math.nextafter(bridge.ns(value["original_deadline_ns"]) / 10**9, -math.inf)
                        inventory.deadline(caller_end)
                        bridge.require(caller_end <= time.monotonic() + 5, "FirstInitNodeOriginalWindowRequired")
                        end = min(end, caller_end)
                        actual_end = min(actual_end, end)
                    else:
                        bridge.require(value == {"schema": "cigar.study-first-init-open.v1", "case": self.owner.case_id},
                                       "FirstInitFrameOriginalOpenRequired")
                    measured("open-check", actual_end, lambda: checked_bootstrap(self.bootstrap, actual_end))
                    measured("reserve", actual_end, lambda: reservation.validate(actual_end))
                    return protocol.canonical_text({"schema": "cigar.study-first-init-window.v1",
                        "case": self.owner.case_id, "nonce": self.bootstrap["nonce"],
                        "original_deadline_ns": str(int(end * 10**9))})
                def exchange_peer(nonce: str, handler: Any) -> None:
                    if "node_delegate" not in self.bootstrap:
                        self.server.exchange(reservation.actor, nonce, original_deadline=end, handler=handler)
                        return
                    def derived(pid: int, actual_end: float) -> dict[str, Any]:
                        observed = reservation.observe_descendant(pid, actual_end)
                        peer = bridge.identity_fields(observed["child"])
                        selected = self.bootstrap["node_delegate"]
                        bridge.require(peer["argv"] == selected["command"] and peer["executable"] == selected["python"]
                                       and bridge.identity_fields(observed["parent"]) == reservation.actor,
                                       "FirstInitNodeOriginalDelegateRequired")
                        checked_bootstrap(self.bootstrap, actual_end)
                        return peer
                    def derive(pid: int, actual_end: float) -> dict[str, Any]:
                        return measured("derive", actual_end, lambda: derived(pid, actual_end))
                    self.server.exchange_delegate(reservation.actor, nonce, original_deadline=end, handler=handler, derive=derive)
                exchange_peer(self.bootstrap["open_nonce"], opened)
                bridge.require(self.server.last_exchange is not None, "FirstInitFrameOpenReceiptRequired")
                self.exchanges.append(cast(dict[str, Any], self.server.last_exchange))
                def admitted(frame: dict[str, Any], actual_end: float) -> str:
                    value = bridge.decode(frame["payload"].encode("ascii") + b"\n")
                    inventory.closed(value, {"schema", "case", "child_pid", "ordinal"})
                    bridge.require(value["schema"] == "cigar.original-study-first-init-launch.v1"
                                   and value["case"] == self.owner.case_id and type(value["ordinal"]) is int
                                   and value["ordinal"] == 0, "FirstInitFrameOriginalLaunchRequired")
                    inventory.integer(value["child_pid"], 1, 2**31 - 1)
                    measured("bootstrap", actual_end, lambda: checked_bootstrap(self.bootstrap, actual_end))
                    before = measured("before-child", actual_end, lambda: reservation.observe_descendant(value["child_pid"], actual_end))
                    child = bridge.identity_fields(before["child"])
                    bridge.require(bridge.identity_fields(before["parent"]) == reservation.actor
                                   and child["argv"] == self.bootstrap["worker_command"]
                                   and child["executable"] == self.bootstrap["worker"],
                                   "FirstInitFrameOriginalWorkerRequired")
                    pin = measured("authorize", actual_end, lambda: self.owner.ledger.authorize_role(value["child_pid"], reservation.actor["pid"],
                        case=self.owner.case_id, role=self.role, ordinal=0,
                        inventories=self.owner.session.inventories, end=actual_end,
                        root_nonce=self.bootstrap["nonce"]))
                    after = measured("after-child", actual_end, lambda: reservation.observe_descendant(value["child_pid"], actual_end))
                    bridge.require(bridge.identity_fields(after["child"]) == child
                                   and bridge.identity_fields(after["parent"]) == reservation.actor,
                                   "FirstInitFrameWorkerChangedBeforeReply")
                    return protocol.canonical_text(pin)
                exchange_peer(self.bootstrap["nonce"], admitted)
                bridge.require(self.server.last_exchange is not None, "FirstInitFrameAdmissionReceiptRequired")
                self.exchanges.append(cast(dict[str, Any], self.server.last_exchange))
            except BaseException as error:
                self.errors.append(error)
                self.owner.errors.append(error)
                self.owner.session.failed = True
            finally:
                self.done.set()
        self.thread = threading.Thread(target=serve)
        self.thread.start()

    def finish(self, end: float) -> None:
        self.cancelled.set()
        primary: BaseException | None = None
        try:
            self.writer.send(b"C")
        except BlockingIOError:
            pass
        except BaseException as error:
            primary = error
        if self.thread is not None:
            self.thread.join(max(0, end - time.monotonic()))
            if self.thread.is_alive() and primary is None:
                primary = ValueError("FirstInitFrameOriginalServerUnjoined")
        for owned in (self.server, self.reader, self.writer):
            try:
                owned.close()
            except BaseException as error:
                if primary is None:
                    primary = error
        self.finish_receipt: dict[str, Any] = {"original_end_ns": str(int(end * 10**9)),
            "thread_joined": self.thread is None or not self.thread.is_alive(),
            "cleanup_complete": primary is None,
            "primary_error_class": None if primary is None else type(primary).__name__}
        if self.chronology is not None:
            self.finish_receipt["chronology"] = self.chronology.receipt()
        if primary is not None:
            raise primary

def exchange(bootstrap: dict[str, Any], *, phase: str, end: float,
             child_pid: int | None = None) -> dict[str, Any]:
    end = bridge.caller_deadline(end)
    bridge.require(phase in {"open", "admit"}, "RootStudyClosedPhaseRequired")
    nonce = bootstrap["open_nonce"] if phase == "open" else bootstrap["nonce"]
    bridge.checksum(nonce)
    root = bridge.identity_fields(bootstrap["root_identity"])
    path = Path(bootstrap["socket"])
    socket_pin = tuple(bootstrap["socket_pin"])
    request: dict[str, Any] = {"schema": "cigar.study-first-init-open.v1", "case": bootstrap["case"]}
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
            bridge.require(payload == {"schema": "cigar.study-first-init-window.v1", "case": bootstrap["case"],
                                       "nonce": bootstrap["nonce"], "original_deadline_ns": reply["original_deadline_ns"]},
                           "RootStudyOriginalWindowRequired")
        else:
            bridge.descriptor(payload)
            record = replay.read(payload, end)
            assert child_pid is not None  # Validated plain integer in the admit phase above.
            actual = bridge.identity_fields(observer.observe(child_pid, original_deadline=end))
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
        return {"schema": "cigar.study-first-init-client-proof.v1", "phase": phase, "window": payload,
                "public": public, "completion": completion, "root_identity": root,
                "original_deadline_ns": str(int(end * 1_000_000_000)), "root_original_deadline_ns": reply["original_deadline_ns"], "verified_ns": str(time.monotonic_ns())}




def open_window(bootstrap: dict[str, Any]) -> dict[str, Any]:
    end = time.monotonic() + 5
    checked_bootstrap(bootstrap, end)
    value = exchange(bootstrap, phase="open", end=end)
    bridge.require(value["window"]["nonce"] == bootstrap["nonce"], "FirstInitFrameOriginalNonceRequired")
    return value


class FirstInitStream:
    """Metadata-only forwarding of the same owned pipe; never a worker proxy.

    The first write and flush consume the original admission end. Subsequent
    operations preserve the SDK's original operation clocks and byte semantics.
    """
    def __init__(self, stream: Any, child: Any, admission: dict[str, Any], path: Path) -> None:
        self.stream, self.child, self.admission, self.path = stream, child, admission, path
        self.end = bridge.ns(admission["original_deadline_ns"]) / 10**9
        self.first = True
        self.record: dict[str, Any] | None = None
        self.transfer_failure: BaseException | None = None
        self.publication_failure: BaseException | None = None
        self.failure_diagnostic: dict[str, Any] | None = None
        self.failure_annotation_error_class: str | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self.stream, name)

    def write(self, body: Any) -> Any:
        if self.transfer_failure is not None:
            raise self.transfer_failure
        if not self.first:
            return self.stream.write(body)
        inventory.deadline(self.end)
        bridge.require(self.record is None, "FirstInitFrameOneOriginalWriteRequired")
        bridge.require(type(body) is bytes and 0 < len(body) <= 32 * 1024 * 1024,
                       "FirstInitFrameOriginalInputBound")
        bridge.require(self.child.returncode is None
                       and os.waitid(os.P_PID, self.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None
                       and observer.ProcessObserver().birth(self.child.pid) == self.admission["child"]["birth"],
                       "FirstInitFrameOriginalReservationChanged")
        self.record = {"schema": "cigar.study-first-init-input.v1", "pid": self.child.pid,
            "birth": self.admission["child"]["birth"], "admission": self.admission["record"],
            "attempted_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
            "started_ns": str(time.monotonic_ns()), "accepted_bytes": 0,
            "flushed": False, "finished_ns": None, "error_class": None,
            "write_calls": 0, "last_write_started_ns": None, "last_write_finished_ns": None,
            "delivery_uncertain": False, "buffered_first_bytes": False,
            "acceptance_authenticated": False}
        bridge.require(bridge.ns(self.record["started_ns"]) >= bridge.ns(self.admission["verified_ns"]),
                       "FirstInitFrameVerificationBeforeInputRequired")
        primary: BaseException | None = None
        descriptor: int | None = None
        was_blocking: bool | None = None
        try:
            descriptor = self.stream.fileno()
            was_blocking = os.get_blocking(descriptor)
            os.set_blocking(descriptor, False)
            # The SDK has not written any bytes to its BufferedWriter yet. Use
            # the same pipe fd so a refused transfer leaves no latent buffered
            # first frame that a subsequent close could flush after the end.
            with selectors.DefaultSelector() as selected:
                selected.register(descriptor, selectors.EVENT_WRITE)
                accepted = 0
                while accepted < len(body):
                    inventory.deadline(self.end)
                    if not selected.select(max(0, self.end - time.monotonic())):
                        inventory.deadline(self.end)
                        raise ValueError("FirstInitFrameOriginalWriteDeadline")
                    inventory.deadline(self.end)
                    self.record["last_write_started_ns"] = str(time.monotonic_ns())
                    self.record["write_calls"] += 1
                    try:
                        count = os.write(descriptor, memoryview(body)[accepted:accepted + 65536])
                    except BlockingIOError:
                        self.record["last_write_finished_ns"] = str(time.monotonic_ns())
                        inventory.deadline(self.end)
                        continue
                    self.record["last_write_finished_ns"] = str(time.monotonic_ns())
                    bridge.require(type(count) is int and count > 0, "FirstInitFrameOriginalWriteCountRequired")
                    accepted += count
                    self.record["accepted_bytes"] = accepted
                    if time.monotonic() >= self.end:
                        self.record["delivery_uncertain"] = True
                    inventory.deadline(self.end)
                return accepted
        except BaseException as error:
            primary = error
            self.transfer_failure = error
            self.record["error_class"] = type(error).__name__
            # A syscall may accept some bytes before returning an error or late;
            # this record never equates a refused/late transfer with delivery.
            self.record["delivery_uncertain"] = True
            setattr(error, "first_init_input_record", self.record)
            self._retain(error)
            raise
        finally:
            if descriptor is not None and was_blocking is not None:
                try:
                    os.set_blocking(descriptor, was_blocking)
                except BaseException as secondary:
                    if primary is not None:
                        setattr(primary, "first_init_blocking_restore_error_class", type(secondary).__name__)
                    else:
                        self.transfer_failure = secondary
                        assert self.record is not None
                        self.record["error_class"] = type(secondary).__name__
                        self.record["delivery_uncertain"] = True
                        setattr(secondary, "first_init_input_record", self.record)
                        self._retain(secondary)
                        raise

    def flush(self) -> Any:
        if self.transfer_failure is not None:
            raise self.transfer_failure
        if not self.first:
            return self.stream.flush()
        bridge.require(self.record is not None, "FirstInitFrameWriteBeforeFlushRequired")
        assert self.record is not None
        primary: BaseException | None = None
        try:
            inventory.deadline(self.end)
            bridge.require(self.record["accepted_bytes"] == self.record["attempted_bytes"],
                           "FirstInitFrameCompleteWriteBeforeFlushRequired")
            # No first-frame bytes are pending in the original BufferedWriter.
            value = self.stream.flush()
            self.record["flushed"] = True
            if time.monotonic() >= self.end:
                self.record["delivery_uncertain"] = True
            inventory.deadline(self.end)
            return value
        except BaseException as error:
            primary = error
            self.transfer_failure = error
            self.record["error_class"] = type(error).__name__
            self.record["delivery_uncertain"] = True
            setattr(error, "first_init_input_record", self.record)
            raise
        finally:
            self.first = False
            self._retain(primary)

    def _retain(self, primary: BaseException | None) -> None:
        assert self.record is not None
        try:
            self.record["finished_ns"] = str(time.monotonic_ns())
            from provider_actor_gate import publish
            publish(self.path, self.record, original_deadline=self.end)
        except BaseException as secondary:
            self.publication_failure = secondary
            if primary is None:
                # A delivered frame is not undone by failed evidence publication.
                # Latch the actual publication error without changing its counts.
                self.transfer_failure = secondary
                try:
                    setattr(secondary, "first_init_input_record", self.record)
                except BaseException as annotation_error:
                    self.failure_annotation_error_class = type(annotation_error).__name__
                raise
            try:
                setattr(primary, "first_init_publication_error_class", type(secondary).__name__)
            except BaseException as annotation_error:
                self.failure_annotation_error_class = type(annotation_error).__name__

    def retain_failure(self, *, original_cleanup_end: float) -> dict[str, Any] | None:
        """One failed diagnostic attempt; no input retry or renewed role authority."""
        if self.failure_diagnostic is not None:
            return self.failure_diagnostic
        if self.transfer_failure is None:
            return None
        row: dict[str, Any] = {"schema": "cigar.study-first-init-failed-diagnostic.v1",
            "status": "publication-failed", "pid": self.child.pid,
            "birth": self.admission["child"]["birth"], "admission": self.admission["record"],
            "input_record": None if self.record is None else dict(self.record),
            "transfer_failure_class": type(self.transfer_failure).__name__,
            "input_publication_error_class": None if self.publication_failure is None else type(self.publication_failure).__name__,
            "original_cleanup_end_ns": str(int(original_cleanup_end * 10**9)),
            "diagnostic": None, "authority_enabled": False, "work_retried": False}
        # Set before any fallible validation/publication: a second call never polls,
        # writes again, or changes the first original cleanup end.
        self.failure_diagnostic = row
        try:
            inventory.deadline(original_cleanup_end)
            bridge.require(original_cleanup_end <= time.monotonic() + 5,
                           "FirstInitFailureOriginalCleanupBound")
            bridge.require(isinstance(self.child, ORIGINAL_POPEN) and self.record is not None
                           and self.record["pid"] == self.child.pid
                           and self.record["birth"] == self.admission["child"]["birth"]
                           and self.record["admission"] == self.admission["record"],
                           "FirstInitFailureOriginalOwnerJoinRequired")
            assert self.record is not None
            bridge.require(type(self.record["attempted_bytes"]) is int
                           and type(self.record["accepted_bytes"]) is int
                           and 0 <= self.record["accepted_bytes"] <= self.record["attempted_bytes"] <= 32 * 1024 * 1024,
                           "FirstInitFailureActualInputCountsRequired")
            bridge.descriptor(self.admission["record"])
            body = {key: value for key, value in row.items() if key not in ("status", "diagnostic")}
            bridge.require(len(bridge.canonical(body)) <= 65536, "FirstInitFailureDiagnosticBound")
            from provider_actor_gate import publish
            row["diagnostic"] = publish(self.path.with_name(self.path.stem + "-failed-diagnostic.json"),
                                        body, original_deadline=original_cleanup_end)
            row["status"] = "retained"
        except BaseException as secondary:
            row["diagnostic_publication_error_class"] = type(secondary).__name__
            try:
                setattr(self.transfer_failure, "first_init_failure_retention_error_class", type(secondary).__name__)
            except BaseException as annotation_error:
                row["primary_annotation_error_class"] = type(annotation_error).__name__
        return row


def admit_before_init(bootstrap: dict[str, Any], child: Any, opened: dict[str, Any],
                      directory: Path) -> dict[str, Any]:
    end = min(bridge.ns(opened["original_deadline_ns"]), bridge.ns(opened["root_original_deadline_ns"])) / 10**9
    checked_bootstrap(bootstrap, end)
    bridge.require(isinstance(child, ORIGINAL_POPEN) and child.returncode is None
                   and child.stdin is not None
                   and os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                   "FirstInitFrameOriginalHandleRequired")
    reply = exchange(bootstrap, phase="admit", child_pid=child.pid, end=end)
    bridge.require(child.returncode is None
                   and os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                   "FirstInitFrameOriginalHandleChanged")
    from provider_actor_gate import publish
    role = selected_role(bootstrap)
    prefix = "first-init" if role == "native-initial" else role + "-first-init"
    record = publish(directory / (prefix + "-admission.json"), reply, original_deadline=end)
    admission = {**reply, "child": reply["public"]["request"]["child"], "record": record}
    child.stdin = FirstInitStream(child.stdin, child, admission, directory / (prefix + "-input.json"))
    inventory.deadline(end)
    return admission
