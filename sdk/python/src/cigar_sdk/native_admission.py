"""Private POSIX diagnostic ROOT native admission, disabled unless explicit.

ROOT delivers the window and original ROOT identity separately. A registered
delegate authenticates the Unix peer; the SDK independently verifies the signed
role and native message using pinned Node built-in crypto. No callback decides
authority, and a successful diagnostic grants no release/acceptance permission.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import selectors
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Literal, Protocol, TypedDict, cast

LIMIT = 65536
MAX_RUNTIME = 512 * 1024 * 1024


class _AdmissionErrorDetails(Protocol):
    """Diagnostics attached to the original exception during cleanup."""

    native_admission_helper: dict[str, Any]
    native_admission_publication_error: str
    native_admission_cleanup_deadline: float
    native_admission_state: Attempt


class NativePin(TypedDict):
    path: str
    bytes: int
    sha256: str


class NativeDelegate(TypedDict):
    command: list[str]
    source: NativePin
    executable: NativePin


class NativeAdmissionOptions(TypedDict):
    schema: Literal["cigar.sdk-root-native-admission.v1"]
    window: NativePin
    root_identity: dict[str, Any]
    delegate: NativeDelegate
    sdk_source: NativePin
    observer_source: NativePin
    records: str


CRYPTO = (
    "const c=await import('node:crypto');"
    "const f=await import('node:fs');"
    "let chunks=[],count=0;"
    "for await(const chunk of process.stdin){count+=chunk.length;"
    "if(count>65536)throw Error('NativeCryptoInputBound');"
    "chunks.push(chunk);}"
    "const body=Buffer.concat(chunks);"
    "const canon=x=>Buffer.from((JSON.stringify(x,(_k,v)=>{"
    "if(typeof v==='number'&&!Number.isSafeInteger(v))throw Error('CanonicalInteger');"
    "if(v&&Object.getPrototypeOf(v)===Object.prototype){"
    "if(Object.keys(v).some(k=>!/^[\\x20-\\x7e]*$/.test(k)))"
    "throw Error('CanonicalKey');"
    "return Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0));}"
    "return v;})+'\\n')"
    ".replace(/[\\u007f-\\uffff]/g,ch=>'\\\\u'+ch.charCodeAt(0).toString(16).padStart(4,'0')),'ascii');"
    "const p=JSON.parse(body.toString('ascii'));"
    "if(!canon(p).equals(body))throw Error('CanonicalInput');"
    "const closed=(x,ks)=>{if(!x||"
    "Array.isArray(x)||typeof x!=='object'||"
    "Object.keys(x).sort().join('|')!==ks.sort().join('|'))"
    "throw Error('ClosedCryptoRecord');return x;};"
    "closed(p,['envelope','request','public_spki','key_sha256','policy_sha256',"
    "'deadline_ns','native_message','native_signature','native_message_sha256']);"
    "const check=()=>{if(process.hrtime.bigint()>=BigInt(p.deadline_ns))"
    "throw Error('OriginalAdmissionExpired');};check();"
    "const hash=x=>c.createHash('sha256').update(x).digest('hex');"
    "const e=closed(p.envelope,['schema','public_spki','signature','verdict']);"
    "const v=closed(e.verdict,['schema','scope','acceptance_enabled','request',"
    "'request_sha256','policy_sha256','key_sha256','issued_ns','expiry_ns']);"
    "const k=Buffer.from(p.public_spki,'base64');"
    "const key=c.createPublicKey({key:k,format:'der',type:'spki'});"
    "const sig=Buffer.from(e.signature,'base64');"
    "if(k.toString('base64')!==p.public_spki||e.public_spki!==p.public_spki||"
    "hash(k)!==p.key_sha256||key.asymmetricKeyType!=='ed25519'||"
    "e.schema!=='cigar.root-signed-observation-envelope.v1'||"
    "sig.length!==64||sig.toString('base64')!==e.signature||"
    "!c.verify(null,canon(v),key,sig))throw Error('InvalidOriginalSignature');"
    "check();if(v.schema!=='cigar.root-signed-observation-verdict.v1'||"
    "v.scope!=='signed-observation-only'||v.acceptance_enabled!==false||"
    "v.policy_sha256!==p.policy_sha256||v.key_sha256!==p.key_sha256||"
    "hash(canon(v.request))!==v.request_sha256||"
    "!canon(v.request).equals(canon(p.request)))throw Error('OriginalRequestBinding');"
    "const now=process.hrtime.bigint();"
    "if(now>=BigInt(v.expiry_ns)||now<BigInt(v.issued_ns)||"
    "BigInt(v.expiry_ns)>BigInt(p.request.expiry_ns))throw Error('OriginalAdmissionExpired');"
    "const message=Buffer.from(p.native_message,'ascii');"
    "if(!/^[0-9a-f]{128}$/.test(p.native_signature)||"
    "hash(message)!==p.native_message_sha256||"
    "!c.verify(null,message,key,Buffer.from(p.native_signature,'hex')))"
    "throw Error('InvalidOriginalNativeSignature');check();"
    "process.stdout.write(canon({schema:'cigar.sdk-native-crypto.v1',"
    "request_sha256:hash(canon(p.request)),native_message_sha256:hash(message)}));"
)


def require(value: bool, code: str) -> None:
    if not value:
        raise ValueError(code)


def closed(value: Any, fields: set[str]) -> dict[str, Any]:
    require(type(value) is dict and set(value) == fields, "ClosedNativeAdmissionRecord")
    return cast(dict[str, Any], value)


def canonical(value: Any) -> bytes:
    def validate(item: Any) -> None:
        if type(item) is dict:
            require(
                all(type(key) is str and all(32 <= ord(c) <= 126 for c in key) for key in item), "NativeCanonicalKey"
            )
            for nested in item.values():
                validate(nested)
        elif type(item) is list:
            for nested in item:
                validate(nested)
        elif type(item) is int:
            require(abs(item) <= 9007199254740991, "NativeCanonicalInteger")
        else:
            require(item is None or type(item) in (str, bool), "NativeCanonicalType")

    validate(value)
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode(
        "ascii"
    )


def decode_wire(body: bytes) -> dict[str, Any]:
    require(0 < len(body) <= LIMIT, "NativeAdmissionFrameBound")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, "NativeAdmissionDuplicateKey")
            result[key] = value
        return result

    value = json.loads(
        body.decode("ascii"),
        object_pairs_hook=pairs,
        parse_constant=lambda _: require(False, "NativeAdmissionNonfinite"),
    )
    require(type(value) is dict, "NativeAdmissionObjectRequired")
    return cast(dict[str, Any], value)


def decode(body: bytes) -> dict[str, Any]:
    value = decode_wire(body)
    require(canonical(value) == body, "NativeAdmissionCanonicalFrame")
    return value


def check(end: float) -> None:
    require(math.isfinite(end) and time.monotonic() < end, "NativeAdmissionDeadline")


def read_pinned(pin: NativePin | dict[str, Any], end: float, *, runtime: bool = False) -> bytes:
    closed(pin, {"path", "bytes", "sha256"})
    maximum = MAX_RUNTIME if runtime else LIMIT
    require(type(pin["bytes"]) is int and 0 <= pin["bytes"] <= maximum, "NativeAdmissionSourceBound")
    path = Path(pin["path"])
    require(path.is_absolute() and path.resolve() == path, "NativeAdmissionCanonicalSource")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)

    def identity(info: os.stat_result) -> tuple[int, ...]:
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == pin["bytes"], "NativeAdmissionRegularSource")
        digest = hashlib.sha256()
        captured = bytearray()
        count = 0
        while True:
            check(end)
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            require(count <= maximum, "NativeAdmissionSourceGrowth")
            digest.update(chunk)
            if not runtime:
                captured.extend(chunk)
        require(
            count == pin["bytes"]
            and digest.hexdigest() == pin["sha256"]
            and identity(before) == identity(os.fstat(fd)) == identity(path.lstat()),
            "NativeAdmissionSourceDrift",
        )
        check(end)
        return bytes(captured)
    finally:
        os.close(fd)


def identity(value: Any) -> dict[str, Any]:
    row = closed(value, {"pid", "birth", "executable", "argv", "boot"})
    require(type(row["pid"]) is int and 0 < row["pid"] < 2**31, "OriginalNativeIdentityPid")
    require(type(row["birth"]) is str and len(row["birth"]) == 64, "OriginalNativeIdentityBirth")
    closed(row["executable"], {"path", "bytes", "sha256"})
    require(
        type(row["argv"]) is list and 0 < len(row["argv"]) <= 32 and all(type(x) is str for x in row["argv"]),
        "OriginalNativeIdentityArgv",
    )
    require(type(row["boot"]) is str and len(row["boot"]) == 36, "OriginalNativeIdentityBoot")
    return row


def native_wire(
    value: dict[str, Any], child: subprocess.Popen[bytes], window: dict[str, Any], *, ready: bool
) -> dict[str, Any]:
    fields = {
        "schema",
        "pid",
        "argv_sha256",
        "case",
        "nonce",
        "role",
        "ordinal",
        "mode",
        "clock_profile",
        "original_deadline_ns",
        "acceptance_authenticated",
    }
    if ready:
        fields.add("parent_pid")
    row = closed(value, fields)
    require(
        row["schema"] == ("cigar.native-initial-ready.v1" if ready else "cigar.native-initial-released.v1")
        and type(row["pid"]) is int
        and row["pid"] == child.pid
        and row["case"] == window["case"]
        and row["nonce"] == window["nonce"]
        and type(row["ordinal"]) is int
        and row["ordinal"] == 0
        and row["role"] == "native-initial"
        and row["mode"] == window["command"][7]
        and row["clock_profile"] == "posix-clock-monotonic.v1"
        and row["original_deadline_ns"] == window["posix_deadline_ns"]
        and row["acceptance_authenticated"] is False
        and row["argv_sha256"] == hashlib.sha256(canonical(window["command"])[:-1]).hexdigest(),
        "OriginalNativeWireRequired",
    )
    if ready:
        require(type(row["parent_pid"]) is int and row["parent_pid"] == os.getpid(), "OriginalNativeParentRequired")
    return row


def prepare(
    config: NativeAdmissionOptions, binary: Path, arguments: tuple[str, ...]
) -> tuple[dict[str, Any], list[str], float]:
    require(sys.platform in ("darwin", "linux"), "NativeAdmissionPlatformUnsupported")
    closed(config, {"schema", "window", "root_identity", "delegate", "sdk_source", "observer_source", "records"})
    require(config["schema"] == "cigar.sdk-root-native-admission.v1", "NativeAdmissionProfileRequired")
    setup_end = time.monotonic() + 5
    window = decode(read_pinned(config["window"], setup_end))
    closed(
        window,
        {
            "schema",
            "scope",
            "acceptance_enabled",
            "case",
            "nonce",
            "ordinal",
            "command",
            "worker",
            "actor",
            "framework_started_ns",
            "framework_deadline_ns",
            "posix_started_ns",
            "posix_deadline_ns",
            "public_spki",
            "key_sha256",
            "provider_identity",
            "provider_program",
            "provider_node",
            "socket",
            "socket_pin",
            "root_identity",
        },
    )
    require(
        window["schema"] == "cigar.root-native-window-bootstrap.v1"
        and window["scope"] == "signed-observation-only"
        and window["acceptance_enabled"] is False
        and window["root_identity"] == config["root_identity"]
        and type(window["actor"]["pid"]) is int
        and window["actor"]["pid"] == os.getpid(),
        "IndependentRootNativeWindowRequired",
    )
    end_ns = int(window["framework_deadline_ns"])
    start_ns = int(window["framework_started_ns"])
    require(0 < end_ns - start_ns <= 5_000_000_000, "OriginalNativeWindowBound")
    end = end_ns / 1_000_000_000
    check(end)
    command = window["command"]
    require(
        type(command) is list and len(command) == 8 and all(type(item) is str for item in command),
        "NativeRootArgvRequired",
    )
    expected_mode = "--graph" if arguments == () else "--broker" if arguments == ("--broker",) else None
    require(
        expected_mode is not None
        and window["command"][7] == expected_mode
        and window["command"][0] == str(binary)
        and window["worker"]["path"] == str(binary),
        "RootNativeWorkerModeRequired",
    )
    require(config["sdk_source"]["path"] == str(Path(__file__).resolve()), "RootSdkAdmissionSourceRequired")
    read_pinned(config["sdk_source"], end)
    read_pinned(window["worker"], end, runtime=True)
    read_pinned(config["delegate"]["source"], end)
    read_pinned(config["delegate"]["executable"], end, runtime=True)
    command = window["command"]
    require(
        type(command) is list and len(command) == 8 and all(type(item) is str for item in command),
        "NativeRootArgvRequired",
    )
    require(
        command[1] == "--native-initial-root-signed-v1"
        and command[3] == window["case"]
        and command[4] == window["nonce"]
        and command[5] == "posix-clock-monotonic.v1"
        and command[6] == window["posix_deadline_ns"],
        "NativeOriginalArgvBinding",
    )
    return window, cast(list[str], command), end


class Attempt:
    """One original failed-admission cleanup window; no trust from this receipt."""

    def __init__(self, config: NativeAdmissionOptions, end: float) -> None:
        self.config = config
        self.end = end
        self.cleanup_end: float | None = None
        self.handles: list[dict[str, Any]] = []
        self.frames: list[bytes] = []
        self.stdout = bytearray()
        self.stdout_observed = 0
        self.writes: list[dict[str, Any]] = []
        self.stderr = bytearray()
        self.stderr_observed = 0
        self.publication_errors: list[str] = []
        self.init_recorded = False
        self.stderr_thread: threading.Thread | None = None
        self.lock = threading.Lock()

    def drain_stderr(self, child: subprocess.Popen[bytes]) -> None:
        assert child.stderr is not None
        stderr_stream = child.stderr

        def drain() -> None:
            try:
                while True:
                    chunk = stderr_stream.read(4096)
                    if not chunk:
                        break
                    self.stderr_observed += len(chunk)
                    self.stderr.extend(chunk[: max(0, LIMIT - len(self.stderr))])
                    if self.stderr_observed > LIMIT:
                        child.kill()
            except OSError, ValueError:
                self.publication_errors.append("NativeStderrDrainError")

        self.stderr_thread = threading.Thread(target=drain, name="cigar-native-admission-stderr", daemon=True)
        self.stderr_thread.start()

    def finish_stderr(self, child: subprocess.Popen[bytes], end: float) -> bool:
        if self.stderr_thread is not None and self.stderr_thread.ident is not None:
            self.stderr_thread.join(timeout=max(0, end - time.monotonic()))
        stopped = self.stderr_thread is None or not self.stderr_thread.is_alive()
        if stopped and child.stderr is not None:
            try:
                child.stderr.close()
            except OSError, ValueError:
                self.publication_errors.append("NativeStderrCloseError")
        return stopped and (child.stderr is None or child.stderr.closed) and not self.publication_errors

    def cleanup_deadline(self) -> float:
        with self.lock:
            if self.cleanup_end is None:
                self.cleanup_end = time.monotonic() + 5
            return self.cleanup_end

    def publish(self, name: str, body: bytes) -> NativePin:
        require(len(body) <= LIMIT, "NativeAdmissionRecordBound")
        root = Path(self.config["records"])
        info = root.lstat()
        require(
            root.resolve() == root
            and stat.S_ISDIR(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == os.getuid(),
            "PrivateNativeRecordDirectoryRequired",
        )
        path = root / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            offset = 0
            while offset < len(body):
                count = os.write(fd, body[offset:])
                require(count > 0, "NativeAdmissionRecordWrite")
                offset += count
        finally:
            os.close(fd)
        return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}

    def retain_helper(self, receipt: dict[str, Any], output: bytes, errors: bytes) -> None:
        index = len(self.handles)
        receipt["stdout"] = self.publish(f"helper-{index}-stdout.bin", output)
        receipt["stderr"] = self.publish(f"helper-{index}-stderr.bin", errors)
        self.handles.append(receipt)

    def retain(self, child: subprocess.Popen[bytes], primary: BaseException | None, *, handed_off: bool) -> None:
        streams = {
            "native_ready_ack": self.publish("native-ready-ack.bin", bytes(self.stdout)),
            "native_stderr": self.publish("native-stderr.bin", bytes(self.stderr)),
        }
        self.publish(
            "admission.json",
            canonical(
                {
                    "schema": "cigar.sdk-native-admission-receipt.v1",
                    "acceptance_authenticated": False,
                    "release_qualified": False,
                    "handed_off": handed_off,
                    "sdk_clock_profile": "python-monotonic.v1",
                    "root_clock_profile": "python-monotonic.v1",
                    "native_clock_profile": "posix-clock-monotonic.v1",
                    "pid": child.pid,
                    "returncode": child.returncode,
                    "original_deadline_ns": str(int(self.end * 1e9)),
                    "cleanup_deadline_ns": None if self.cleanup_end is None else str(int(self.cleanup_end * 1e9)),
                    "primary_class": None if primary is None else type(primary).__name__,
                    "streams": streams,
                    "stdout_observed": self.stdout_observed,
                    "stdout_truncated": self.stdout_observed > LIMIT,
                    "stderr_observed": self.stderr_observed,
                    "stderr_truncated": self.stderr_observed > LIMIT,
                    "helpers": self.handles,
                    "writes": self.writes,
                }
            ),
        )


def pipe_write(child: subprocess.Popen[bytes], body: bytes, end: float, attempts: list[dict[str, Any]]) -> None:
    require(0 < len(body) <= LIMIT, "NativeAdmissionInputBound")
    assert child.stdin is not None
    attempt: dict[str, Any] = {
        "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
        "completed_bytes": 0,
        "started_ns": str(time.monotonic_ns()),
        "error_class": None,
    }
    attempts.append(attempt)
    os.set_blocking(child.stdin.fileno(), False)
    try:
        with selectors.DefaultSelector() as selected:
            selected.register(child.stdin, selectors.EVENT_WRITE)
            while attempt["completed_bytes"] < len(body):
                check(end)
                if selected.select(min(0.05, max(0, end - time.monotonic()))):
                    offset = attempt["completed_bytes"]
                    count = os.write(child.stdin.fileno(), body[offset : offset + 4096])
                    require(count > 0, "NativeAdmissionPipeWrite")
                    attempt["completed_bytes"] += count
        check(end)
    except BaseException as error:
        attempt["error_class"] = type(error).__name__
        raise
    finally:
        attempt["finished_ns"] = str(time.monotonic_ns())


def exchange_process(command: list[str], body: bytes, state: Attempt, *, observe: NativePin | None = None) -> bytes:
    """Bound input/output, observe actual crypto child before any signed input."""
    end = state.end
    require(0 < len(body) <= LIMIT, "NativeAdmissionHelperInputBound")
    check(end)
    child = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        bufsize=0,
    )
    receipt: dict[str, Any] = {
        "pid": child.pid,
        "argv": command,
        "returncode": None,
        "cleanup_complete": False,
        "original_observation": None,
        "input_completed_bytes": 0,
        "stdout_observed": 0,
        "stderr_observed": 0,
        "cleanup_errors": [],
    }
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    primary: BaseException | None = None
    assert child.stdin is not None and child.stdout is not None and child.stderr is not None
    try:
        if observe is not None:
            import cigar_sdk.native_process as process_observer

            require(
                state.config["observer_source"]["path"] == str(Path(process_observer.__file__).resolve()),
                "RootSdkObserverSourceRequired",
            )
            read_pinned(state.config["observer_source"], end)
            original = process_observer.observe(child.pid, original_deadline=end)
            require(
                original["executable"] == observe and original["argv"] == command, "OriginalSdkCryptoProcessRequired"
            )
            receipt["original_observation"] = original
        for stream in (child.stdin, child.stdout, child.stderr):
            os.set_blocking(stream.fileno(), False)
        with selectors.DefaultSelector() as selected:
            selected.register(child.stdin, selectors.EVENT_WRITE, "stdin")
            selected.register(child.stdout, selectors.EVENT_READ, "stdout")
            selected.register(child.stderr, selectors.EVENT_READ, "stderr")
            while selected.get_map():
                check(end)
                for key, _ in selected.select(min(0.05, max(0, end - time.monotonic()))):
                    if key.data == "stdin":
                        offset = receipt["input_completed_bytes"]
                        receipt["input_completed_bytes"] += os.write(key.fd, body[offset : offset + 4096])
                        if receipt["input_completed_bytes"] == len(body):
                            selected.unregister(key.fileobj)
                            child.stdin.close()
                    else:
                        chunk = os.read(key.fd, 4096)
                        if not chunk:
                            selected.unregister(key.fileobj)
                            continue
                        buffer = buffers[key.data]
                        receipt[key.data + "_observed"] += len(chunk)
                        buffer.extend(chunk[: max(0, LIMIT - len(buffer))])
                        require(receipt[key.data + "_observed"] <= LIMIT, "NativeAdmissionHelperOutputBound")
            child.wait(timeout=max(0, end - time.monotonic()))
            check(end)
            require(child.returncode == 0, "NativeAdmissionHelperFailed")
    except BaseException as error:
        primary = error
    finally:
        if child.returncode is None:
            cleanup = state.cleanup_deadline()
            try:
                child.kill()
            except OSError as error:
                receipt["cleanup_errors"].append(type(error).__name__)
            try:
                child.wait(timeout=max(0, cleanup - time.monotonic()))
            except (OSError, subprocess.TimeoutExpired) as error:
                receipt["cleanup_errors"].append(type(error).__name__)
        for stream in (child.stdin, child.stdout, child.stderr):
            try:
                stream.close()
            except (OSError, ValueError) as error:
                receipt["cleanup_errors"].append(type(error).__name__)
        receipt.update(
            returncode=child.returncode,
            cleanup_complete=child.returncode is not None
            and all(stream.closed for stream in (child.stdin, child.stdout, child.stderr))
            and not receipt["cleanup_errors"],
            input_bytes=len(body),
            input_sha256=hashlib.sha256(body).hexdigest(),
        )
        try:
            state.retain_helper(receipt, bytes(buffers["stdout"]), bytes(buffers["stderr"]))
        except BaseException as error:
            if primary is None:
                primary = error
            else:
                cast(_AdmissionErrorDetails, primary).native_admission_publication_error = type(error).__name__
    if primary is not None:
        cast(_AdmissionErrorDetails, primary).native_admission_helper = receipt
        raise primary
    return bytes(buffers["stdout"])


def _admit(
    child: subprocess.Popen[bytes], config: NativeAdmissionOptions, window: dict[str, Any], state: Attempt
) -> float:
    """Consume ready/ACK before handing unchanged pipes to the SDK reader."""
    end = state.end
    assert child.stdout is not None and child.stdin is not None
    stdout_stream = child.stdout
    os.set_blocking(stdout_stream.fileno(), False)

    def line() -> dict[str, Any]:
        body = bytearray()
        with selectors.DefaultSelector() as selected:
            selected.register(stdout_stream, selectors.EVENT_READ)
            while True:
                check(end)
                if selected.select(min(0.05, max(0, end - time.monotonic()))):
                    byte = os.read(stdout_stream.fileno(), 1)
                    require(bool(byte), "NativeAdmissionEarlyEOF")
                    state.stdout_observed += len(byte)
                    state.stdout.extend(byte[: max(0, LIMIT - len(state.stdout))])
                    body.extend(byte)
                    require(state.stdout_observed <= LIMIT, "NativeAdmissionTotalOutputBound")
                    require(len(body) <= LIMIT, "NativeAdmissionReadyBound")
                    if byte == b"\n":
                        state.frames.append(bytes(body))
                        return decode_wire(bytes(body))

    ready = native_wire(line(), child, window, ready=True)
    require(
        ready["schema"] == "cigar.native-initial-ready.v1"
        and ready["pid"] == child.pid
        and ready["parent_pid"] == os.getpid()
        and ready["case"] == window["case"]
        and ready["nonce"] == window["nonce"]
        and ready["original_deadline_ns"] == window["posix_deadline_ns"],
        "OriginalNativeReadyRequired",
    )
    packet = {
        "schema": "cigar.native-delegate-request.v1",
        "socket": window["socket"],
        "socket_pin": window["socket_pin"],
        "root_identity": config["root_identity"],
        "nonce": window["nonce"],
        "case": window["case"],
        "child_pid": child.pid,
        "actor_pid": os.getpid(),
        "ordinal": 0,
        "original_deadline_ns": window["framework_deadline_ns"],
    }
    output = exchange_process(config["delegate"]["command"], canonical(packet), state)
    public = closed(
        decode(output),
        {
            "schema",
            "bootstrap",
            "policy_pin",
            "policy",
            "request",
            "envelope",
            "native_release",
            "admission",
            "root_identity",
            "delegate",
        },
    )
    bootstrap = closed(
        public["bootstrap"],
        {"schema", "scope", "acceptance_enabled", "policy_sha256", "key_sha256", "public_spki", "provider_identity"},
    )
    require(
        bootstrap["schema"] == "cigar.root-public-observation-bootstrap.v1"
        and bootstrap["scope"] == "signed-observation-only"
        and bootstrap["acceptance_enabled"] is False
        and bootstrap["provider_identity"] == window["provider_identity"],
        "OriginalNativeProviderRequired",
    )
    key_bytes = base64.b64decode(window["public_spki"], validate=True)
    require(
        base64.b64encode(key_bytes).decode("ascii") == window["public_spki"]
        and hashlib.sha256(key_bytes).hexdigest() == window["key_sha256"]
        and key_bytes[-32:].hex() == window["command"][2],
        "PinnedNativePublicKeyRequired",
    )
    identity(config["root_identity"])
    identity(window["actor"])
    identity(window["provider_identity"])
    require(
        public["schema"] == "cigar.root-native-delegated-bootstrap.v1"
        and public["root_identity"] == config["root_identity"]
        and public["bootstrap"]["public_spki"] == window["public_spki"]
        and public["bootstrap"]["key_sha256"] == window["key_sha256"],
        "IndependentRootNativeProofRequired",
    )
    request = closed(
        public["request"],
        {
            "schema",
            "registration",
            "case",
            "role",
            "ordinal",
            "child",
            "parent",
            "nonce",
            "started_ns",
            "expiry_ns",
            "inventories",
        },
    )
    identity(request["child"])
    identity(request["parent"])
    require(
        request["schema"] == "cigar.child-authentication-request.v2"
        and type(request["ordinal"]) is int
        and int(request["started_ns"])
        <= time.monotonic_ns()
        < int(request["expiry_ns"])
        <= int(window["framework_deadline_ns"]),
        "OriginalNativeRequestWindow",
    )
    closed(public["envelope"], {"schema", "public_spki", "signature", "verdict"})
    closed(
        public["envelope"]["verdict"],
        {
            "schema",
            "scope",
            "acceptance_enabled",
            "request",
            "request_sha256",
            "policy_sha256",
            "key_sha256",
            "issued_ns",
            "expiry_ns",
        },
    )
    require(
        request["case"] == window["case"]
        and request["nonce"] == window["nonce"]
        and request["role"] == "native-initial"
        and request["ordinal"] == 0
        and request["child"]["pid"] == child.pid
        and request["parent"] == window["actor"]
        and request["child"]["argv"] == window["command"]
        and request["child"]["executable"] == window["worker"],
        "OriginalNativeSignedRoleRequired",
    )
    signed = closed(public["native_release"], {"schema", "envelope", "native_signature", "native_message_sha256"})
    require(signed["schema"] == "cigar.original-issuer-native-initial.v1", "OriginalNativeReleaseRequired")
    require(signed["envelope"] == public["envelope"], "NativeEnvelopeJoinRequired")
    require(
        hashlib.sha256(canonical(public["policy"])).hexdigest() == public["bootstrap"]["policy_sha256"]
        and decode(read_pinned(public["policy_pin"], end)) == public["policy"]
        and config["sdk_source"] in public["policy"]["sources"]
        and config["observer_source"] in public["policy"]["sources"],
        "NativeRootPolicySourceBinding",
    )
    message = "\n".join(
        [
            "cigar.native-initial-release.v1",
            str(child.pid),
            str(os.getpid()),
            ready["argv_sha256"],
            window["case"],
            window["nonce"],
            "native-initial",
            "0",
            window["command"][7],
            "posix-clock-monotonic.v1",
            window["posix_deadline_ns"],
            "",
        ]
    )
    crypto = {
        "envelope": public["envelope"],
        "request": request,
        "public_spki": window["public_spki"],
        "key_sha256": window["key_sha256"],
        "policy_sha256": public["bootstrap"]["policy_sha256"],
        "deadline_ns": window["framework_deadline_ns"],
        "native_message": message,
        "native_signature": signed["native_signature"],
        "native_message_sha256": signed["native_message_sha256"],
    }
    read_pinned(window["provider_node"], end, runtime=True)
    verified = exchange_process(
        [window["provider_node"]["path"], "--input-type=module", "--eval", CRYPTO],
        canonical(crypto),
        state,
        observe=window["provider_node"],
    )
    require(
        decode(verified)
        == {
            "schema": "cigar.sdk-native-crypto.v1",
            "request_sha256": hashlib.sha256(canonical(request)).hexdigest(),
            "native_message_sha256": hashlib.sha256(message.encode("ascii")).hexdigest(),
        },
        "NativeCryptoResultBinding",
    )
    read_pinned(config["sdk_source"], end)
    read_pinned(config["delegate"]["source"], end)
    check(end)
    pipe_write(child, signed["native_signature"].encode("ascii") + b"\n", end, state.writes)
    ack = native_wire(line(), child, window, ready=False)
    require(
        ack["schema"] == "cigar.native-initial-released.v1"
        and ack["pid"] == child.pid
        and ack["case"] == window["case"]
        and ack["nonce"] == window["nonce"],
        "NativeAdmissionAckRequired",
    )
    check(end)
    os.set_blocking(child.stdout.fileno(), True)
    os.set_blocking(child.stdin.fileno(), True)
    return end


def admit(
    child: subprocess.Popen[bytes], config: NativeAdmissionOptions, window: dict[str, Any], end: float
) -> tuple[float, Attempt]:
    state = Attempt(config, end)
    primary: BaseException | None = None
    try:
        state.drain_stderr(child)
        result = _admit(child, config, window, state)
        state.retain(child, None, handed_off=True)
        return result, state
    except BaseException as error:
        primary = error
        details = cast(_AdmissionErrorDetails, error)
        details.native_admission_cleanup_deadline = state.cleanup_deadline()
        details.native_admission_state = state
        raise
    finally:
        if primary is not None:
            # The SDK owning channel performs native original wait/pipe disposal
            # under this exact shared end, then publishes via finish_failure.
            pass


def finish_failure(child: subprocess.Popen[bytes], error: BaseException) -> None:
    state = getattr(error, "native_admission_state", None)
    if isinstance(state, Attempt):
        try:
            state.finish_stderr(child, state.cleanup_deadline())
            state.retain(child, error, handed_off=False)
        except BaseException as secondary:
            cast(_AdmissionErrorDetails, error).native_admission_publication_error = type(secondary).__name__


def finish_channel(child: subprocess.Popen[bytes], state: Attempt, end: float) -> bool:
    complete = state.finish_stderr(child, end)
    try:
        state.publish(
            "native-terminal.json",
            canonical(
                {
                    "schema": "cigar.sdk-native-terminal.v1",
                    "pid": child.pid,
                    "returncode": child.returncode,
                    "stderr_observed": state.stderr_observed,
                    "stderr_truncated": state.stderr_observed > LIMIT,
                    "stderr": state.publish("native-final-stderr.bin", bytes(state.stderr)),
                    "stderr_closed": complete,
                    "cleanup_complete": child.returncode is not None and complete,
                    "release_qualified": False,
                }
            ),
        )
    except BaseException as error:
        state.publication_errors.append(type(error).__name__)
        complete = False
    return complete
