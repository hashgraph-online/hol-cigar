"""Actor-side ROOT peer authentication; no issuer keys or admission callback."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import subprocess
import time
from typing import Any, cast

import provider_actor_replay as replay
import provider_inventory as inventory
import provider_launch_transport as transport
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge


import base64
import json
import selectors

MODES = {"--observe", "--state", "--mutation"}
LEGACY_LOADER = 'exec(\'import base64,hashlib,io,json,os,selectors,sys,time\\nfrom pathlib import Path\\np=Path(sys.argv[1]);h=sys.argv[2];m=sys.argv[3];e=int(sys.argv[4]);fd=sys.stdin.fileno();raw=bytearray()\\nos.set_blocking(fd,False)\\nwith selectors.DefaultSelector() as selected:\\n selected.register(fd,selectors.EVENT_READ)\\n while True:\\n  assert time.monotonic_ns()<e\\n  assert selected.select(max(0,(e-time.monotonic_ns())/1000000000))\\n  chunk=os.read(fd,65536)\\n  if not chunk:break\\n  raw.extend(chunk)\\n  assert len(raw)<=6*1024*1024\\nassert time.monotonic_ns()<e\\nv=json.loads(raw,object_pairs_hook=lambda q:dict(q) if len(dict(q))==len(q) else (_ for _ in ()).throw(ValueError("DuplicateCapsuleField")))\\nassert set(v)=={\\\'input_base64\\\',\\\'source_base64\\\'} and all(type(x) is str for x in v.values())\\nassert json.dumps(v,sort_keys=True,separators=(\\\',\\\',\\\':\\\')).encode(\\\'ascii\\\')+b\\\'\\\\n\\\'==raw\\nb=base64.b64decode(v[\\\'source_base64\\\'],validate=True);body=base64.b64decode(v[\\\'input_base64\\\'],validate=True)\\nassert base64.b64encode(b).decode(\\\'ascii\\\')==v[\\\'source_base64\\\'] and base64.b64encode(body).decode(\\\'ascii\\\')==v[\\\'input_base64\\\']\\nassert len(b)<=65536 and len(body)<=4*1024*1024 and b.isascii() and body.isascii() and hashlib.sha256(b).hexdigest()==h and time.monotonic_ns()<e\\nsys.path.insert(0,str(p.parent));g={\\\'__file__\\\':str(p),\\\'__name__\\\':\\\'cigar_original_protocol\\\'}\\nexec(compile(b,str(p),\\\'exec\\\'),g);sys.argv=[str(p),m];sys.stdin=io.TextIOWrapper(io.BytesIO(body),encoding=\\\'ascii\\\')\\nassert time.monotonic_ns()<e\\ng[\\\'main\\\']()\\n\')'
LOADER = 'exec(\'import base64,hashlib,io,json,os,selectors,sys,time\\nfrom pathlib import Path\\np=Path(sys.argv[1]);h=sys.argv[2];m=sys.argv[3];e=int(sys.argv[4]);cp=Path(sys.argv[5]);ch=sys.argv[6];fd=sys.stdin.fileno();raw=bytearray()\\nos.set_blocking(fd,False)\\nwith selectors.DefaultSelector() as selected:\\n selected.register(fd,selectors.EVENT_READ)\\n while True:\\n  assert time.monotonic_ns()<e\\n  assert selected.select(max(0,(e-time.monotonic_ns())/1000000000))\\n  chunk=os.read(fd,65536)\\n  if not chunk:break\\n  raw.extend(chunk)\\n  assert len(raw)<=6*1024*1024\\nassert time.monotonic_ns()<e\\nv=json.loads(raw,object_pairs_hook=lambda q:dict(q) if len(dict(q))==len(q) else (_ for _ in ()).throw(ValueError("DuplicateCapsuleField")))\\nassert set(v)=={\\\'input_base64\\\',\\\'source_base64\\\',\\\'closing\\\',\\\'closing_source_base64\\\'} and type(v[\\\'closing\\\']) is dict and all(type(v[x]) is str for x in (\\\'input_base64\\\',\\\'source_base64\\\',\\\'closing_source_base64\\\'))\\nassert json.dumps(v,sort_keys=True,separators=(\\\',\\\',\\\':\\\')).encode(\\\'ascii\\\')+b\\\'\\\\n\\\'==raw\\nb=base64.b64decode(v[\\\'source_base64\\\'],validate=True);body=base64.b64decode(v[\\\'input_base64\\\'],validate=True)\\nassert base64.b64encode(b).decode(\\\'ascii\\\')==v[\\\'source_base64\\\'] and base64.b64encode(body).decode(\\\'ascii\\\')==v[\\\'input_base64\\\']\\nassert len(b)<=65536 and len(body)<=4*1024*1024 and b.isascii() and body.isascii() and hashlib.sha256(b).hexdigest()==h and time.monotonic_ns()<e\\nsys.path.insert(0,str(p.parent));g={\\\'__file__\\\':str(p),\\\'__name__\\\':\\\'cigar_original_protocol\\\'}\\nexec(compile(b,str(p),\\\'exec\\\'),g);sys.argv=[str(p),m];sys.stdin=io.TextIOWrapper(io.BytesIO(body),encoding=\\\'ascii\\\')\\nassert time.monotonic_ns()<e\\ncb=base64.b64decode(v[\\\'closing_source_base64\\\'],validate=True)\\nassert len(cb)<=65536 and cb.isascii() and base64.b64encode(cb).decode(\\\'ascii\\\')==v[\\\'closing_source_base64\\\'] and hashlib.sha256(cb).hexdigest()==ch\\nsys.path.insert(0,str(cp.parent))\\ncg={\\\'__file__\\\':str(cp),\\\'__name__\\\':\\\'cigar_delivered_protocol_closing\\\'}\\nexec(compile(cb,str(cp),\\\'exec\\\'),cg)\\nfinish_original_protocol_close=cg[\\\'finish_original_protocol_close\\\']\\nprimary=None\\ntry:\\n g[\\\'main\\\']()\\nexcept BaseException as error:\\n primary=error\\n raise\\nfinally:\\n try:finish_original_protocol_close(v[\\\'closing\\\'])\\n except BaseException as cleanup:\\n  if primary is None:raise\\n  setattr(primary,\\\'study_protocol_closing_error_class\\\',type(cleanup).__name__)\\n\')'


def protocol_nonce(seed: str, ordinal: int, phase: str) -> str:
    bridge.checksum(seed)
    inventory.integer(ordinal, 0, 511)
    bridge.require(phase in {"open", "admit"}, "RootStudyProtocolPhaseRequired")
    return hashlib.sha256((seed + ":protocol:" + str(ordinal) + ":" + phase).encode("ascii")).hexdigest()


def registered_command(python: dict[str, Any], source: dict[str, Any], mode: str, end_ns: str, *, closing_source: dict[str, Any] | None = None) -> list[str]:
    bridge.descriptor(python)
    bridge.descriptor(source)
    bridge.ns(end_ns)
    bridge.require(mode in MODES, "RootStudyRegisteredProtocolModeRequired")
    command = [python["path"], "-I", "-B", "-c", LEGACY_LOADER if closing_source is None else LOADER,
               source["path"], source["sha256"], mode, end_ns]
    if closing_source is not None:
        bridge.descriptor(closing_source)
        command += [closing_source["path"], closing_source["sha256"]]
    return command


def exchange(bootstrap: dict[str, Any], *, phase: str, end: float,
             child_pid: int | None = None, verify: bool = True, ordinal: int, mode: str,
             window: dict[str, Any] | None = None) -> dict[str, Any]:
    end = bridge.caller_deadline(end)
    bridge.require(phase in {"open", "admit"}, "RootStudyClosedPhaseRequired")
    inventory.integer(ordinal, 0, 511)
    bridge.require(mode in MODES, "RootStudyRegisteredProtocolModeRequired")
    nonce = protocol_nonce(bootstrap["protocol_seed"], ordinal, phase)
    bridge.checksum(nonce)
    root = bridge.identity_fields(bootstrap["root_identity"])
    path = Path(bootstrap["socket"])
    socket_pin = tuple(bootstrap["socket_pin"])
    request: dict[str, Any] = {"schema": "cigar.study-protocol-open.v1", "case": bootstrap["case"], "ordinal": ordinal, "mode": mode}
    if phase == "admit":
        bridge.require(type(child_pid) is int, "RootStudyOriginalMonitorPIDRequired")
        if child_pid is None:
            raise ValueError("RootStudyOriginalMonitorPIDRequired")
        inventory.integer(child_pid, 1, 2**31 - 1)
        request = {"schema": "cigar.original-protocol-launch.v1", "case": bootstrap["case"],
                   "child_pid": child_pid, "ordinal": ordinal}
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
            inventory.closed(payload, {"schema", "case", "ordinal", "mode", "nonce", "command", "source", "executable", "original_deadline_ns"})
            bridge.require(payload["schema"] == "cigar.study-protocol-window.v1"
                           and payload["case"] == bootstrap["case"] and payload["ordinal"] == ordinal
                           and payload["mode"] == mode and payload["source"] == bootstrap["protocol_source"]
                           and payload["executable"] == bootstrap["python"]
                           and payload["nonce"] == protocol_nonce(bootstrap["protocol_seed"], ordinal, "admit")
                           and payload["original_deadline_ns"] == reply["original_deadline_ns"]
                           and payload["command"] == registered_command(bootstrap["python"], bootstrap["protocol_source"], mode, payload["original_deadline_ns"], closing_source=closing_source_pin(bootstrap)),
                           "RootStudyOriginalProtocolWindowRequired")
        else:
            bridge.descriptor(payload)
            record = replay.read(payload, end)
            bridge.require(window is not None, "RootStudyProtocolWindowRequired")
            assert window is not None and child_pid is not None
            actual = bridge.identity_fields(observer.observe(child_pid, original_deadline=end))
            signed = record["request"]
            bridge.require(record["released"] is True and record["case"] == bootstrap["case"]
                           and record["role"] == "protocol" and record["role_ordinal"] == ordinal
                           and signed["registration"] == bootstrap["execution_registration"]
                           and signed["child"] == actual and actual["argv"] == window["command"]
                           and actual["executable"] == bootstrap["python"]
                           and signed["role"] == "protocol" and signed["ordinal"] == ordinal
                           and signed["case"] == bootstrap["case"] and signed["nonce"] == nonce
                           and signed["expiry_ns"] == reply["original_deadline_ns"]
                           and bridge.ns(signed["started_ns"]) < bridge.ns(signed["expiry_ns"]),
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
        return {"schema": "cigar.study-protocol-client-proof.v1", "phase": phase, "window": payload,
                "public": public, "completion": completion, "root_identity": root,
                "original_deadline_ns": str(int(end * 1_000_000_000)), "root_original_deadline_ns": reply["original_deadline_ns"], "verified_ns": str(time.monotonic_ns())}


def selected_bootstrap(value: dict[str, Any]) -> dict[str, Any]:
    selected = value["protocol"]
    inventory.closed(selected, {"schema", "seed", "source", "delegate_command", "sources", "modes"})
    bridge.require(selected["schema"] == "cigar.study-protocol-bootstrap.v1", "RootStudyProtocolProfileRequired")
    return {**value, "protocol_seed": selected["seed"], "protocol_source": selected["source"],
            "protocol_delegate_command": selected["delegate_command"]}


def read_source(pin: dict[str, Any], end: float) -> bytes:
    import stat
    bridge.descriptor(pin)
    inventory.deadline(end)
    path = Path(pin["path"])
    bridge.require(path.resolve(strict=True) == path and not path.is_symlink(), "RootStudyProtocolSourceCanonical")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        bridge.require(stat.S_ISREG(before.st_mode) and before.st_size == pin["bytes"]
                       and 0 < before.st_size <= 65536 and not stat.S_IMODE(before.st_mode) & 0o022,
                       "RootStudyProtocolSourceBound")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(65537)
        bridge.require(len(body) == pin["bytes"] and hashlib.sha256(body).hexdigest() == pin["sha256"]
                       and inventory.identity(before) == inventory.identity(os.fstat(fd))
                       and inventory.identity(before) == inventory.identity(path.lstat()), "RootStudyProtocolSourceDrift")
        body.decode("ascii", errors="strict")
        inventory.deadline(end)
        return body
    finally:
        os.close(fd)


CLOSING_PROFILE = "cigar.study-protocol-owned-closing.v1"


def finish_original_protocol_close(gate: dict[str, Any]) -> None:
    """Original child stays alive until its monitor records closing, never a terminal."""
    from durable_acceptance_resources import ExecutableObserver, publish, role_allowed
    inventory.closed(gate, {"pid", "parent_pid", "identity", "monitor_directory", "role", "completion_profile"})
    bridge.require(type(gate["pid"]) is int and gate["pid"] == os.getpid()
                   and type(gate["parent_pid"]) is int and gate["parent_pid"] == os.getppid()
                   and gate["completion_profile"] == CLOSING_PROFILE
                   and role_allowed(gate["role"]) and gate["role"].startswith("protocol-"),
                   "StudyProtocolOriginalClosingIdentityRequired")
    end = time.monotonic() + 5
    actual = ExecutableObserver().identify(os.getpid(), gate["identity"]["executable"])
    bridge.require(actual["birth_id"] == gate["identity"]["birth_id"], "StudyProtocolOriginalClosingBirthRequired")
    inventory.deadline(end)
    directory = Path(gate["monitor_directory"])
    bridge.require(directory.resolve(strict=True) == directory and directory.stat().st_uid == os.getuid()
                   and directory.stat().st_mode & 0o777 == 0o700, "StudyProtocolPrivateMonitorRequired")
    ending = {"pid": os.getpid(), "role": gate["role"], "birth_id": actual["birth_id"],
              "completion_profile": CLOSING_PROFILE, "cleanup_deadline_ns": str(int(end * 1_000_000_000))}
    publish(directory / (gate["role"] + ".ending.json"), ending, private=True)
    acknowledgement = directory / (gate["role"] + ".ending-observed.json")
    while not acknowledgement.exists():
        inventory.deadline(end)
        time.sleep(min(0.005, max(0, end - time.monotonic())))
    acknowledged = replay.read(bridge.binding(acknowledgement, end), end)
    bridge.require(acknowledged == {**ending, "closing_recorded": True}, "StudyProtocolOriginalClosingAcknowledgementRequired")
    inventory.deadline(end)


def closing_source_pin(bootstrap: dict[str, Any]) -> dict[str, Any] | None:
    bridge.require(bootstrap["runtime"] in {"python", "node"}, "StudyProtocolClosingRuntimeRequired")
    pins = [pin for pin in bootstrap["protocol"]["sources"] if Path(pin["path"]).name == "provider_study_protocol_client.py"]
    bridge.require(len(pins) == 1, "StudyProtocolExactClosingSourceRequired")
    bridge.descriptor(pins[0])
    return cast(dict[str, Any], pins[0])


def dispose_original_protocol(child: subprocess.Popen[bytes], *, resources: Any, role: str,
                              original_identity: dict[str, Any] | None, cleanup_end: float,
                              cleanup_errors: list[str]) -> float:
    """Closing precedes owned kill/reap; terminal status comes only from original handle."""
    ending = resources.directory / (role + ".ending.json")
    if ending.exists():
        try:
            bridge.require(original_identity is not None, "StudyProtocolOriginalIdentityUnavailable")
            assert original_identity is not None
            close = replay.read(bridge.binding(ending, cleanup_end), cleanup_end)
            bridge.require(close["pid"] == child.pid and close["role"] == role
                           and close["birth_id"] == original_identity["birth_id"]
                           and close["completion_profile"] == CLOSING_PROFILE,
                           "StudyProtocolOriginalCleanupBudgetJoin")
            cleanup_end = min(cleanup_end, int(close["cleanup_deadline_ns"]) / 1_000_000_000)
        except BaseException as error:
            cleanup_errors.append(type(error).__name__)
    elif original_identity is not None and role in resources.identities:
        try:
            resources.begin_terminal(role, child, deadline=cleanup_end)
        except BaseException as error:
            cleanup_errors.append(type(error).__name__)
    try:
        if child.returncode is None:
            status = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if status is None or status.si_code not in {os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED}:
                child.kill()
    except BaseException as error:
        cleanup_errors.append(type(error).__name__)
    try:
        child.wait(timeout=max(0, cleanup_end - time.monotonic()))
    except BaseException as error:
        cleanup_errors.append(type(error).__name__)
    if child.stdin is not None:
        try:
            child.stdin.close()
        except BaseException as error:
            cleanup_errors.append(type(error).__name__)
    if child.returncode is not None and original_identity is not None and role in resources.identities:
        try:
            resources.terminal(role, child, deadline=cleanup_end)
        except BaseException as error:
            cleanup_errors.append(type(error).__name__)
    return cleanup_end


def run_protocol(bootstrap: dict[str, Any], *, ordinal: int, mode: str, body: bytes,
                 stdout: Any, stderr: Any, directory: Path, operation_deadline: float | None = None, resources: Any, role: str) -> subprocess.CompletedProcess[bytes]:
    import provider_actor_gate as gates
    bridge.require(type(body) is bytes and len(body) <= 4 * 1024 * 1024, "RootStudyProtocolInputBound")
    bootstrap = selected_bootstrap(bootstrap)
    bridge.require(type(ordinal) is int and 0 <= ordinal < len(bootstrap["protocol"]["modes"])
                   and mode == bootstrap["protocol"]["modes"][ordinal], "RootStudyRegisteredProtocolModesRequired")
    local_end = time.monotonic() + 5
    opened = exchange(bootstrap, phase="open", ordinal=ordinal, mode=mode, end=local_end)
    window = opened["window"]
    end = min(local_end, int(opened["original_deadline_ns"]) / 1_000_000_000)
    child: subprocess.Popen[bytes] | None = None
    primary: BaseException | None = None
    proof: dict[str, Any] | None = None
    attempt: dict[str, Any] | None = None
    cleanup_errors: list[str] = []
    source: bytes | None = None
    original_identity: dict[str, Any] | None = None
    try:
        source = read_source(window["source"], end)
        bridge.require(len(source) <= 65536 and bridge.binding(Path(window["source"]["path"]), end) == window["source"]
                       and hashlib.sha256(source).hexdigest() == window["source"]["sha256"], "RootStudyOriginalProtocolSourceChanged")
        inventory.deadline(end)
        closing_pin = closing_source_pin(bootstrap)
        bridge.require(closing_pin is not None, "StudyProtocolClosingSourceRequired")
        assert closing_pin is not None
        closing_source = read_source(closing_pin, end)
        bridge.require(len(closing_source) <= 65536 and closing_source.isascii()
                       and hashlib.sha256(closing_source).hexdigest() == closing_pin["sha256"],
                       "StudyProtocolClosingSourceDrift")
        child = subprocess.Popen(window["command"], stdin=subprocess.PIPE, stdout=stdout, stderr=stderr)
        original_identity = resources.register(role, child, bootstrap["python"])
        inventory.deadline(end)
        proof = exchange(bootstrap, phase="admit", ordinal=ordinal, mode=mode, window=window,
                         child_pid=child.pid, end=end)
        bridge.require(child.returncode is None and os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                       "RootStudyOriginalProtocolReservationChanged")
        header = json.dumps({"input_base64": base64.b64encode(body).decode("ascii"),
            "source_base64": base64.b64encode(source).decode("ascii"),
            "closing_source_base64": base64.b64encode(closing_source).decode("ascii"),
            "closing": {"pid": child.pid, "parent_pid": os.getpid(), "identity": original_identity,
                "monitor_directory": str(resources.directory), "role": role, "completion_profile": CLOSING_PROFILE}}, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        bridge.require(len(header) <= 6 * 1024 * 1024, "RootStudyProtocolCapsuleBound")
        assert child.stdin is not None
        os.set_blocking(child.stdin.fileno(), False)
        payload = header
        attempt = {"attempted_bytes": len(payload), "completed_bytes": 0, "started_ns": str(time.monotonic_ns()),
                   "finished_ns": None, "error_class": None, "header_sha256": hashlib.sha256(header).hexdigest(),
                   "body_sha256": hashlib.sha256(body).hexdigest(), "body_bytes": len(body)}
        write_primary: BaseException | None = None
        try:
            with selectors.DefaultSelector() as selected:
                selected.register(child.stdin, selectors.EVENT_WRITE)
                offset = 0
                while offset < len(payload):
                    inventory.deadline(end)
                    bridge.require(bool(selected.select(max(0, end - time.monotonic()))), "RootStudyProtocolInputDeadline")
                    written = os.write(child.stdin.fileno(), payload[offset:offset + 65536])
                    offset += written
                    attempt["completed_bytes"] = offset
            inventory.deadline(end)
        except BaseException as error:
            write_primary = error
            attempt["error_class"] = type(error).__name__
            raise
        finally:
            attempt["finished_ns"] = str(time.monotonic_ns())
            try:
                child.stdin.close()
            except BaseException as error:
                if write_primary is None:
                    raise
                setattr(write_primary, "study_protocol_input_close_error_class", type(error).__name__)
        operation_end = time.monotonic() + 120
        if operation_deadline is not None:
            operation_end = min(operation_end, operation_deadline)
        child.wait(timeout=max(0, operation_end - time.monotonic()))
        bridge.require(child.returncode == 0, "RootStudyProtocolOperationFailed")
        return subprocess.CompletedProcess(child.args, child.returncode)
    except BaseException as error:
        primary = error
        raise
    finally:
        cleanup_end = time.monotonic() + 5
        if child is not None:
            cleanup_end = dispose_original_protocol(child, resources=resources, role=role,
                original_identity=original_identity, cleanup_end=cleanup_end, cleanup_errors=cleanup_errors)
        cleanup_only = primary is None and bool(cleanup_errors)
        if cleanup_only:
            primary = ValueError("RootStudyProtocolCleanupIncomplete")
        receipt = {"schema": "cigar.study-protocol-owned-terminal.v1", "ordinal": ordinal, "mode": mode,
            "command": window["command"], "pid": None if child is None else child.pid,
            "returncode": None if child is None else child.returncode, "primary_error_class": None if primary is None else type(primary).__name__,
            "input_attempt": attempt, "cleanup_errors": cleanup_errors,
            "cleanup_complete": child is not None and child.returncode is not None and not cleanup_errors,
            "acceptance_authenticated": False}
        try:
            if isinstance(primary, bridge.OwnedFailure):
                streams = {}
                for name, raw in (("stdout", primary.stdout), ("stderr", primary.stderr)):
                    path = directory / ("verifier-" + name + ".raw")
                    with path.open("xb") as stream:
                        stream.write(raw[:bridge.LIMIT])
                    path.chmod(0o600)
                    streams[name] = bridge.binding(path, cleanup_end)
                receipt["failed_verifier"] = {"receipt": primary.receipt, "streams": streams}
            if proof is not None:
                receipt["admission"] = gates.publish(directory / "admission.json", proof, original_deadline=cleanup_end)
            pending_path = directory / "terminal-pending.json"
            gates.publish(pending_path, receipt, original_deadline=cleanup_end)
            inventory.deadline(cleanup_end)
            terminal_path = directory / "terminal.json"
            os.link(pending_path, terminal_path, follow_symlinks=False)
            terminal_pin = bridge.binding(terminal_path, cleanup_end)
            if primary is not None:
                setattr(primary, "study_protocol_terminal", terminal_pin)
        except BaseException as error:
            if primary is not None:
                setattr(primary, "study_protocol_publication_error_class", type(error).__name__)
            else:
                raise
        if cleanup_only:
            assert primary is not None
            raise primary
