"""ROOT admission before the supported original compactor request, never before startup."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import selectors
import socket
import threading
import time
import sys
from typing import Any, Callable, cast

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import provider_actor_replay as replay
import provider_inventory as inventory
import provider_lineage as lineage
import provider_launch_transport as transport
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge

PROFILE = "cigar.study-compactor-request.v1"
NODE_PROFILE = "cigar.study-compactor-request.v2"
COMPACTOR_ROLES = ("compactor-preflight", "compactor-copy")
FLAGS = {"compactor-preflight": "--broker-compact-capabilities-stdio-v2", "compactor-copy": "--broker-compact-copy-stdio-v2"}

def selected_role(value: dict[str, Any]) -> str:
    bridge.require(value.get("schema") in (PROFILE, NODE_PROFILE) and value.get("role") in COMPACTOR_ROLES
                   and type(value.get("ordinal")) is int and value["ordinal"] == 0,
                   "CompactorAdmissionRegisteredRoleRequired")
    return cast(str, value["role"])


def checked_bootstrap(value: dict[str, Any], end: float) -> None:
    _checked_bootstrap(value, end)


def _checked_bootstrap(value: dict[str, Any], end: float, *,
                       held_worker: dict[str, Any] | None = None) -> None:
    inventory.closed(value, {"schema", "execution_registration", "case", "socket", "socket_pin",
        "root_identity", "open_nonce", "nonce", "worker", "worker_command", "sources"}
        | {"role", "ordinal"} | ({"node_delegate"} if value.get("schema") == NODE_PROFILE else set()))
    role = selected_role(value)
    bridge.require(role in COMPACTOR_ROLES, "CompactorAdmissionProfileRequired")
    bridge.descriptor(value["execution_registration"])
    bridge.descriptor(value["worker"])
    bridge.checksum(value["case"])
    bridge.checksum(value["nonce"])
    bridge.checksum(value["open_nonce"])
    bridge.identity_fields(value["root_identity"])
    bridge.require(value["worker_command"] == [value["worker"]["path"], FLAGS[role], "owned-stdio-release-byte.v2"],
                   "OriginalBrokerFirstFrameCommandRequired")
    bridge.require(type(value["sources"]) is list and len(value["sources"]) == 2,
                   "CompactorAdmissionSourceClosureRequired")
    names = {Path(pin["path"]).name: pin for pin in value["sources"]}
    bridge.require(set(names) == {"provider_study_compactor.py", "provider_recorded_verify.mjs"},
                   "CompactorAdmissionExactSourceNamesRequired")
    for name, pin in names.items():
        bridge.require(pin["path"] == str(Path(__file__).resolve().with_name(name))
                       and bridge.binding(Path(pin["path"]), end) == pin,
                       "CompactorAdmissionSourceDrift")
    if value["schema"] == NODE_PROFILE:
        delegated = inventory.closed(value["node_delegate"], {"python", "command"})
        bridge.descriptor(delegated["python"])
        bridge.require(delegated["command"] == [delegated["python"]["path"], "-I", "-B",
                       str(Path(__file__).resolve()), "--node-delegate"], "CompactorAdmissionDelegateCommand")
        bridge.require(bridge.binding(Path(delegated["python"]["path"]), end) == delegated["python"],
                       "CompactorAdmissionDelegateRuntimeDrift")
    bridge.require((bridge.binding(Path(value["worker"]["path"]), end) if held_worker is None
                    else held_worker) == value["worker"], "OriginalBrokerExecutableChanged")
    inventory.deadline(end)


def joint_request_entry(reservation: Any, bootstrap: dict[str, Any], child_pid: int, parent_pid: int,
                        *, case: str, role: str, nonce: str, end: float,
                        make_request: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
    """Create one request inside a closed fresh worker/actor/guardian boundary.

    Only the request escapes, after every held FD and process guard has passed.
    Later authorization and transport boundaries obtain their own fresh bodies.
    """
    bridge.require(type(reservation) is protocol.RootGuardianReservation
                   and end <= reservation.workflow_deadline and reservation.actor["pid"] == parent_pid,
                   "OriginalCompactorReservationRequired")
    bridge.require(selected_role(bootstrap) == role and bootstrap["case"] == case
                   and bootstrap["nonce"] == nonce, "OriginalCompactorEntryRegistrationRequired")
    source_pins = bootstrap.get("sources")
    bridge.require(type(source_pins) is list and len(source_pins) == 2,
                   "CompactorAdmissionSourceClosureRequired")
    source_paths = [Path(bridge.descriptor(pin)["path"]) for pin in cast(list[dict[str, Any]], source_pins)]
    bridge.require(set(source_paths) == {Path(__file__).resolve(),
                   Path(__file__).resolve().with_name("provider_recorded_verify.mjs")}
                   and all(path.is_absolute() and path.resolve(strict=True) == path
                           and not path.is_symlink() for path in source_paths),
                   "CompactorAdmissionExactSourceNamesRequired")
    pids = (child_pid, parent_pid, reservation.guardian.pid)
    bridge.require(len(set(pids)) == 3, "LineageOriginalChainPids")
    def live() -> None:
        inventory.deadline(end)
        bridge.require(reservation.guardian.returncode is None
                       and os.waitid(os.P_PID, reservation.guardian.pid,
                           os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                       "OriginalGuardianNotLiveReserved")
        bridge.require(lineage.parent_pid(child_pid) == parent_pid
                       and lineage.parent_pid(parent_pid) == reservation.guardian.pid,
                       "OriginalParentMismatch")
    live()
    request_value: dict[str, Any] | None = None
    def checked(rows: tuple[dict[str, Any], ...]) -> None:
        nonlocal request_value
        child, actor, guardian = rows
        live()
        bridge.require(bridge.identity_fields(actor) == reservation.actor
                       and bridge.identity_fields(guardian) == reservation.guardian_identity,
                       "OriginalGuardianActorReservationChanged")
        _checked_bootstrap(bootstrap, end, held_worker=child["executable"])
        bridge.require(child["argv"] == bootstrap["worker_command"]
                       and child["executable"] == bootstrap["worker"],
                       "CompactorAdmissionOriginalWorkerRequired")
        request_value = make_request({"schema": "cigar.provider-lineage-observation.v1",
            "child": child, "parent": actor, "kernel_parent_pid": parent_pid,
            "acceptance_enabled": False})
        live()
    # Keep original source descriptors open through request creation and final checks.
    source_fds: list[tuple[Path, int, tuple[int, ...]]] = []
    try:
        for path in source_paths:
            inventory.deadline(end)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                identity = inventory.identity(os.fstat(fd))
            except BaseException:
                os.close(fd)
                raise
            source_fds.append((path, fd, identity))
        observer.observe_group(pids, original_deadline=end, closed_check=checked)
        live()
        for path, fd, identity in source_fds:
            bridge.require(path.resolve(strict=True) == path and not path.is_symlink()
                           and inventory.identity(os.fstat(fd)) == identity
                           and inventory.identity(path.lstat()) == identity,
                           "CompactorAdmissionSourceDrift")
        inventory.deadline(end)
        bridge.require(request_value is not None, "OriginalCompactorRequestEntryRequired")
        return cast(dict[str, Any], request_value)
    finally:
        primary = sys.exception()
        cleanup_error: OSError | None = None
        for _, fd, _ in source_fds:
            try:
                os.close(fd)
            except OSError as error:
                cleanup_error = error if cleanup_error is None else cleanup_error
        if cleanup_error is not None and primary is None:
            raise cleanup_error


class RootCompactorAdmission:
    """One original five-second window, opened before native spawn by ROOT."""
    def __init__(self, owner: Any, worker: dict[str, Any], sources: list[dict[str, Any]],
                 setup_end: float, *, role: str = "compactor-preflight") -> None:
        bridge.require(role in COMPACTOR_ROLES, "CompactorAdmissionRegisteredRoleRequired")
        self.role = role
        self.owner = owner
        bridge.descriptor(worker)
        bridge.require(bridge.binding(Path(worker["path"]), setup_end) == worker,
                       "OriginalBrokerExecutableChanged")
        bridge.require(type(sources) is list and len(sources) == 2,
                       "CompactorAdmissionSourceClosureRequired")
        source_names = {Path(pin["path"]).name for pin in sources}
        bridge.require(source_names == {"provider_study_compactor.py", "provider_recorded_verify.mjs"},
                       "CompactorAdmissionExactSourceNamesRequired")
        for pin in sources:
            bridge.require(pin["path"] == str(Path(__file__).resolve().with_name(Path(pin["path"]).name))
                           and bridge.binding(Path(pin["path"]), setup_end) == pin,
                           "CompactorAdmissionSourceDrift")
        created: list[Any] = []
        try:
            self.server = transport.RootPeerTransport(owner.session.socket_directory / f"k{owner.index:03d}-{COMPACTOR_ROLES.index(role)}.sock")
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
            self.bootstrap: dict[str, Any] = {"schema": PROFILE, "execution_registration": owner.ledger.registration,
                "case": owner.case_id, "socket": str(self.server.path), "socket_pin": list(self.server.pin),
                "root_identity": bridge.identity_fields(observer.observe(os.getpid(), original_deadline=setup_end)),
                "open_nonce": os.urandom(32).hex(), "nonce": os.urandom(32).hex(),
                "worker": worker, "worker_command": [worker["path"], FLAGS[role], "owned-stdio-release-byte.v2"], "sources": sources, "role": role, "ordinal": 0}
            if owner.runtime == "node":
                self.bootstrap["schema"] = NODE_PROFILE
                self.bootstrap["node_delegate"] = {"python": owner.python,
                    "command": [owner.python["path"], "-I", "-B", str(Path(__file__).resolve()), "--node-delegate"]}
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
        bridge.require(self.thread is None, "CompactorAdmissionAlreadyReserved")
        def serve() -> None:
            try:
                with selectors.DefaultSelector() as selected:
                    selected.register(self.server.listener, selectors.EVENT_READ, "request")
                    selected.register(self.reader, selectors.EVENT_READ, "cancel")
                    ready = selected.select(max(0, workflow_end - time.monotonic()))
                    if self.cancelled.is_set() or any(key.data == "cancel" for key, _ in ready):
                        return
                    bridge.require(bool(ready), "CompactorAdmissionWorkflowDeadline")
                end = min(time.monotonic() + 5, workflow_end)
                caller_end_ns: str | None = None
                transport_end = end
                def opened(frame: dict[str, Any], actual_end: float) -> str:
                    nonlocal end, caller_end_ns
                    value = bridge.decode(frame["payload"].encode("ascii") + b"\n")
                    inventory.closed(value, {"schema", "case", "caller_original_deadline_ns"})
                    bridge.require(value["schema"] == "cigar.study-compactor-request-open.v1" and value["case"] == self.owner.case_id,
                                   "CompactorAdmissionOriginalOpenRequired")
                    caller_end_ns = value["caller_original_deadline_ns"]
                    end = min(end, bridge.ns(caller_end_ns) / 10**9)
                    actual_end = min(actual_end, end)
                    inventory.deadline(actual_end)
                    checked_bootstrap(self.bootstrap, actual_end)
                    reservation.validate(actual_end)
                    return protocol.canonical_text({"schema": "cigar.study-compactor-request-window.v1",
                        "case": self.owner.case_id, "nonce": self.bootstrap["nonce"],
                        "original_deadline_ns": str(int(transport_end * 10**9)),
                        "caller_original_deadline_ns": caller_end_ns})
                def derive(pid: int, actual_end: float) -> dict[str, Any]:
                    observed = reservation.observe_descendant(pid, actual_end)
                    peer = bridge.identity_fields(observed["child"])
                    bridge.require(bridge.identity_fields(observed["parent"]) == reservation.actor
                        and peer["executable"] == self.bootstrap["node_delegate"]["python"]
                        and peer["argv"] == self.bootstrap["node_delegate"]["command"],
                        "CompactorAdmissionOriginalDelegateRequired")
                    return peer
                def exchanged(nonce: str, handler: Any) -> None:
                    if self.bootstrap["schema"] == NODE_PROFILE:
                        self.server.exchange_delegate(reservation.actor, nonce, original_deadline=end,
                                                      handler=handler, derive=derive)
                    else:
                        self.server.exchange(reservation.actor, nonce, original_deadline=end, handler=handler)
                exchanged(self.bootstrap["open_nonce"], opened)
                inventory.deadline(end)
                bridge.require(self.server.last_exchange is not None, "CompactorAdmissionOpenReceiptRequired")
                self.exchanges.append(cast(dict[str, Any], self.server.last_exchange))
                def admitted(frame: dict[str, Any], actual_end: float) -> str:
                    value = bridge.decode(frame["payload"].encode("ascii") + b"\n")
                    inventory.closed(value, {"schema", "case", "child_pid", "ordinal", "caller_original_deadline_ns"})
                    bridge.require(value["schema"] == "cigar.original-study-compactor-request-launch.v1"
                                   and value["case"] == self.owner.case_id and type(value["ordinal"]) is int
                                   and value["ordinal"] == 0 and value["caller_original_deadline_ns"] == caller_end_ns,
                                   "CompactorAdmissionOriginalLaunchRequired")
                    inventory.integer(value["child_pid"], 1, 2**31 - 1)
                    pin = self.owner.ledger.authorize_role(value["child_pid"], reservation.actor["pid"],
                        case=self.owner.case_id, role=self.role, ordinal=0,
                        inventories=self.owner.session.inventories, end=actual_end,
                        root_nonce=self.bootstrap["nonce"],
                        compactor_entry=(reservation, self.bootstrap))
                    admitted_record = replay.read(pin, actual_end)
                    after = reservation.observe_descendant(value["child_pid"], actual_end)
                    bridge.require(bridge.identity_fields(after["child"]) == admitted_record["request"]["child"]
                                   and bridge.identity_fields(after["parent"]) == reservation.actor
                                   and after["child"]["argv"] == self.bootstrap["worker_command"]
                                   and after["child"]["executable"] == self.bootstrap["worker"],
                                   "CompactorAdmissionWorkerChangedBeforeReply")
                    return protocol.canonical_text(pin)
                exchanged(self.bootstrap["nonce"], admitted)
                bridge.require(self.server.last_exchange is not None, "CompactorAdmissionAdmissionReceiptRequired")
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
                primary = ValueError("CompactorAdmissionOriginalServerUnjoined")
        for owned in (self.server, self.reader, self.writer):
            try:
                owned.close()
            except BaseException as error:
                if primary is None:
                    primary = error
        self.finish_receipt = {"original_end_ns": str(int(end * 10**9)),
            "thread_joined": self.thread is None or not self.thread.is_alive(),
            "cleanup_complete": primary is None,
            "primary_error_class": None if primary is None else type(primary).__name__}
        if primary is not None:
            raise primary

def exchange(bootstrap: dict[str, Any], *, phase: str, end: float,
             child_pid: int | None = None, caller_end_ns: str | None = None,
             verify: bool = True) -> dict[str, Any]:
    end = bridge.caller_deadline(end)
    bridge.require(type(verify) is bool and (verify or bootstrap.get("schema") == NODE_PROFILE),
                   "CompactorAdmissionLocalVerifierRequired")
    bridge.require(phase in {"open", "admit"}, "RootStudyClosedPhaseRequired")
    if caller_end_ns is not None:
        # The authenticated wire value is exact; float seconds only bound waits.
        caller_end = bridge.ns(caller_end_ns) / 10**9
        if phase == "open":
            bridge.require(caller_end <= end, "RootStudyOriginalCallerWindow")
        end = min(end, caller_end)
        inventory.deadline(end)
    nonce = bootstrap["open_nonce"] if phase == "open" else bootstrap["nonce"]
    bridge.checksum(nonce)
    root = bridge.identity_fields(bootstrap["root_identity"])
    path = Path(bootstrap["socket"])
    socket_pin = tuple(bootstrap["socket_pin"])
    request: dict[str, Any] = {"schema": "cigar.study-compactor-request-open.v1", "case": bootstrap["case"],
                               "caller_original_deadline_ns": str(int(end * 10**9)) if caller_end_ns is None else caller_end_ns}
    if phase == "admit":
        bridge.require(type(child_pid) is int, "RootStudyOriginalMonitorPIDRequired")
        if child_pid is None:
            raise ValueError("RootStudyOriginalMonitorPIDRequired")
        inventory.integer(child_pid, 1, 2**31 - 1)
        request = {"schema": "cigar.original-study-compactor-request-launch.v1", "case": bootstrap["case"],
                   "child_pid": child_pid, "ordinal": 0,
                   "caller_original_deadline_ns": str(int(end * 10**9)) if caller_end_ns is None else caller_end_ns}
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
            inventory.closed(payload, {"schema", "case", "nonce", "original_deadline_ns", "caller_original_deadline_ns"})
            bridge.require(payload == {"schema": "cigar.study-compactor-request-window.v1", "case": bootstrap["case"],
                                       "nonce": bootstrap["nonce"], "original_deadline_ns": reply["original_deadline_ns"],
                                       "caller_original_deadline_ns": request["caller_original_deadline_ns"]},
                           "RootStudyOriginalWindowRequired")
            end = min(end, bridge.ns(payload["caller_original_deadline_ns"]) / 10**9)
            inventory.deadline(end)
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
            if verify:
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
        return {"schema": "cigar.study-compactor-request-client-proof.v1", "phase": phase, "window": payload,
                "public": public, "completion": completion, "root_identity": root,
                "original_deadline_ns": str(int(end * 1_000_000_000)), "root_original_deadline_ns": reply["original_deadline_ns"], "verified_ns": str(time.monotonic_ns())}


def admit_original(bootstrap: dict[str, Any], child: Any, worker: dict[str, Any],
                   operation_end: float) -> dict[str, Any]:
    """Exactly one fresh five-second window, clamped to the original operation end.

    Caller has registered this original child but has not written request bytes.
    Authentication, local signature verification and ROOT ACK share this end.
    """
    end = min(time.monotonic() + 5, bridge.caller_deadline(operation_end))
    checked_bootstrap(bootstrap, end)
    bridge.require(worker == bootstrap["worker"] and child.args == bootstrap["worker_command"]
                   and child.stdin is not None and child.returncode is None,
                   "OriginalCompactorHandleCommandRequired")
    original = bridge.identity_fields(observer.observe(child.pid, original_deadline=end))
    opened = exchange(bootstrap, phase="open", end=end)
    end = min(end, bridge.ns(opened["original_deadline_ns"]) / 10**9)
    admitted = exchange(bootstrap, phase="admit", end=end, child_pid=child.pid,
                        caller_end_ns=opened["window"]["caller_original_deadline_ns"])
    end = min(end, bridge.ns(admitted["original_deadline_ns"]) / 10**9)
    bridge.require(bridge.identity_fields(observer.observe(child.pid, original_deadline=end)) == original
                   and original["executable"] == worker and original["argv"] == bootstrap["worker_command"],
                   "OriginalCompactorChangedBeforeRequest")
    inventory.deadline(end)
    return {"schema": "cigar.original-compactor-admission.v1", "role": selected_role(bootstrap),
            "pid": child.pid, "identity": original, "open": opened, "admission": admitted,
            "original_end_ns": str(int(end * 10**9)), "verified_ns": str(time.monotonic_ns()),
            "request_input_attempted": False, "before_process_startup": False}


def node_delegate_main() -> None:
    """Node-owned peer transports public proof; Node verifies before native input."""
    raw = sys.stdin.buffer.read(bridge.LIMIT + 1)
    bridge.require(len(raw) <= bridge.LIMIT, "CompactorDelegateInputBound")
    value = inventory.closed(bridge.decode(raw), {"schema", "bootstrap", "phase", "child_pid",
        "actor_pid", "original_deadline_ns", "caller_original_deadline_ns"})
    bridge.require(value["schema"] == "cigar.study-compactor-delegate-input.v1"
                   and value["phase"] in ("open", "admit"), "CompactorDelegateClosedProfile")
    if value["phase"] == "open":
        bridge.require(value["caller_original_deadline_ns"] is None and value["child_pid"] is None,
                       "CompactorDelegateOriginalOpenCaller")
    else:
        bridge.ns(value["caller_original_deadline_ns"])
        inventory.integer(value["child_pid"], 1, 2**31 - 1)
    end = bridge.caller_deadline(bridge.ns(value["original_deadline_ns"]) / 10**9)
    inventory.integer(value["actor_pid"], 1, 2**31 - 1)
    bridge.require(value["actor_pid"] == os.getppid(), "CompactorDelegateOriginalActorParent")
    import provider_lineage as lineage
    observed = lineage.observe_lineage(os.getpid(), value["actor_pid"], original_deadline=end)
    actor = bridge.identity_fields(observed["parent"])
    bootstrap = value["bootstrap"]
    checked_bootstrap(bootstrap, end)
    bridge.require(bootstrap["schema"] == NODE_PROFILE and observed["child"]["argv"] ==
                   bootstrap["node_delegate"]["command"], "CompactorDelegateRegisteredCommand")
    reply = exchange(bootstrap, phase=value["phase"], end=end, child_pid=value["child_pid"],
                     caller_end_ns=value["original_deadline_ns"] if value["phase"] == "open"
                                   else value["caller_original_deadline_ns"], verify=False)
    if value["phase"] == "admit":
        worker = lineage.observe_lineage(value["child_pid"], actor["pid"], original_deadline=end)
        bridge.require(bridge.identity_fields(worker["parent"]) == actor
            and bridge.identity_fields(worker["child"]) == reply["public"]["request"]["child"],
            "CompactorDelegateOriginalWorkerParent")
    bridge.require(os.getppid() == actor["pid"], "CompactorDelegateActorChanged")
    identity = bridge.identity_fields(observer.observe(os.getpid(), original_deadline=end))
    inventory.deadline(end)
    sys.stdout.buffer.write(bridge.canonical({"schema": "cigar.study-compactor-delegate-output.v1",
        "reply": reply, "delegate": identity, "actor": actor}))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    bridge.require(sys.argv[1:] == ["--node-delegate"], "CompactorDelegateCLIProfile")
    node_delegate_main()
