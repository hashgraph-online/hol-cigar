"""Process and local pipe contracts on synthetic inputs. No acceptance authority."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from cigar_sdk import native_admission as admission
from cigar_sdk import native_process as observation
from cigar_sdk.context import _WorkerChannel

posix = pytest.mark.skipif(sys.platform not in {"linux", "darwin"}, reason="POSIX native observation profile")


def pin(path):
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


@pytest.fixture
def records(tmp_path):
    directory = tmp_path.resolve() / "receipts"
    directory.mkdir(mode=0o700)
    return directory


def test_identity_and_record_codec_are_strict(tmp_path):
    path = tmp_path.resolve() / "worker"
    path.write_bytes(b"fixture")
    record = dict(pid=61, birth="1" * 64, argv=[str(path)], boot="0" * 36, executable=pin(path))
    assert admission.identity(admission.decode(admission.canonical(record))) == record
    for key, value in (
        ("pid", True),
        ("pid", 0),
        ("argv", []),
        ("argv", [1]),
        ("argv", ["x"] * 33),
        ("birth", ""),
        ("boot", None),
        ("executable", {}),
    ):
        with pytest.raises(ValueError):
            admission.identity({**record, key: value})
    for invalid in ({"n": 2**53}, {"n": 1.5}, {"café": "value"}, {"n": (1, 2)}):
        with pytest.raises(ValueError):
            admission.canonical(invalid)
    for body in (b"", b"{}", b"[]\n", b'{"a":1, "b":2}\n', b"x" * (admission.LIMIT + 1)):
        with pytest.raises(ValueError):
            admission.decode(body)
    for deadline in (True, 0, time.monotonic() - 1, time.monotonic() + 10):
        with pytest.raises(ValueError):
            observation.observation_deadline(deadline)


def test_unsupported_admission_refuses_before_open_or_spawn(tmp_path, monkeypatch):
    if sys.platform in {"linux", "darwin"}:
        monkeypatch.setattr(admission.sys, "platform", "win32")

    def unexpected(*args, **kwargs):
        pytest.fail("unsupported admission reached a file or process")

    monkeypatch.setattr(admission, "read_pinned", unexpected)
    monkeypatch.setattr(subprocess, "Popen", unexpected)
    for args in ((), ("--broker",)):
        with pytest.raises(ValueError, match="NativeAdmissionPlatformUnsupported"):
            _WorkerChannel(Path(sys.executable).resolve(), 3, args, {})
    assert not list(tmp_path.iterdir())


@posix
def test_pinned_descriptors_require_an_unchanged_regular_file(tmp_path):
    path = tmp_path.resolve() / "worker"
    path.write_bytes(b"fixture")
    end = time.monotonic() + 5
    data = pin(path)
    assert admission.read_pinned(data, end) == b"fixture"
    assert admission.read_pinned(data, end, runtime=True) == b""
    assert observation.executable_hash(path, original_deadline=end) == data
    for change in ({"bytes": True}, {"bytes": -1}, {"path": "relative"}, {"bytes": 1}, {"sha256": "0" * 64}):
        with pytest.raises(ValueError):
            admission.read_pinned({**data, **change}, end)
    path.write_bytes(b"changed")
    with pytest.raises(ValueError, match="SourceDrift"):
        admission.read_pinned(data, end)
    path.write_bytes(b"")
    with pytest.raises(ValueError, match="RegularRequired"):
        observation.executable_hash(path)


@pytest.mark.parametrize("mode", ["--graph", "--broker"])
def test_prepare_pinned_window_rejects_wrong_worker_mode_and_parent(records, mode):
    local = records.parent / "stand-in"
    local.write_bytes(b"test fixture")
    sdk = pin(Path(admission.__file__).resolve())
    config = {
        "schema": "cigar.sdk-root-native-admission.v1",
        "root_identity": {"id": "test"},
        "delegate": {"executable": pin(local), "source": pin(local)},
        "sdk_source": sdk,
        "observer_source": pin(Path(observation.__file__).resolve()),
        "records": str(records),
    }
    ts = time.monotonic_ns()
    deadline = str(ts + 4_000_000_000)
    command = [
        str(local),
        "--native-initial-root-signed-v1",
        "test",
        "case",
        "nonce",
        "posix-clock-monotonic.v1",
        deadline,
        mode,
    ]
    window = dict(
        schema="cigar.root-native-window-bootstrap.v1",
        scope="signed-observation-only",
        acceptance_enabled=False,
        root_identity=config["root_identity"],
        actor={"pid": os.getpid()},
        framework_started_ns=str(ts),
        framework_deadline_ns=deadline,
        posix_started_ns=str(ts),
        posix_deadline_ns=deadline,
        command=command,
        worker=pin(local),
        case="case",
        nonce="nonce",
        ordinal=0,
        public_spki=None,
        key_sha256=None,
        provider_identity=None,
        provider_program=None,
        provider_node=None,
        socket=None,
        socket_pin=None,
    )
    f = records.parent / "window.json"
    f.write_bytes(admission.canonical(window))
    config["window"] = pin(f)
    args = () if mode == "--graph" else ("--broker",)
    if sys.platform not in {"linux", "darwin"}:
        with pytest.raises(ValueError, match="NativeAdmissionPlatformUnsupported"):
            admission.prepare(config, local, args)
    else:
        check_posix_window(config, local, args, f, window, ts, command, deadline)
    check_native_wire(window, mode, command, deadline)


def check_posix_window(config, local, args, f, window, ts, command, deadline):
    result, argv, end = admission.prepare(config, local, args)
    assert (result, argv, end) == (window, command, int(deadline) / 1e9)
    with pytest.raises(ValueError, match="WorkerMode"):
        admission.prepare(config, local, ("--unknown",))
    for update in (
        {"actor": {"pid": -1}},
        {"acceptance_enabled": True},
        {"command": command[:-1]},
        {"framework_deadline_ns": str(ts)},
        {"command": [*command[:3], "changed", *command[4:]]},
    ):
        f.write_bytes(admission.canonical({**window, **update}))
        with pytest.raises(ValueError):
            admission.prepare({**config, "window": pin(f)}, local, args)


def check_native_wire(window, mode, command, deadline):
    child = SimpleNamespace(pid=123)
    wire = dict(
        pid=child.pid,
        case="case",
        nonce="nonce",
        ordinal=0,
        role="native-initial",
        mode=mode,
        clock_profile=command[5],
        original_deadline_ns=deadline,
        acceptance_authenticated=False,
        argv_sha256=hashlib.sha256(admission.canonical(command)[:-1]).hexdigest(),
    )
    ready = dict(wire, schema="cigar.native-initial-ready.v1", parent_pid=os.getpid())
    assert admission.native_wire(ready, child, window, ready=True) == ready
    released = dict(wire, schema="cigar.native-initial-released.v1")
    assert admission.native_wire(released, child, window, ready=False) == released
    with pytest.raises(ValueError, match="ParentRequired"):
        admission.native_wire({**ready, "parent_pid": 0}, child, window, ready=True)
    with pytest.raises(ValueError, match="WireRequired"):
        admission.native_wire({**ready, "ordinal": True}, child, window, ready=True)


@posix
def test_helper_preserves_bytes_and_refuses_to_replace_receipts(records):
    state = admission.Attempt({"records": str(records)}, time.monotonic() + 5)
    body = b"chunk" * 3500
    args = [
        sys.executable,
        "-I",
        "-c",
        "import sys;sys.stderr.write('note');sys.stdout.buffer.write(sys.stdin.buffer.read())",
    ]
    assert admission.exchange_process(args, body, state) == body
    [receipt] = state.handles
    assert receipt["cleanup_complete"] and receipt["input_completed_bytes"] == len(body)
    assert receipt["stderr_observed"] == 4 and receipt["stdout_observed"] == len(body)
    for stream, expected in (("stdout", body), ("stderr", b"note")):
        path = Path(receipt[stream]["path"])
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 and pin(path) == receipt[stream]
        with pytest.raises(FileExistsError):
            state.publish(path.name, b"other")
        assert path.read_bytes() == expected
    with pytest.raises(ValueError, match="InputBound"):
        admission.exchange_process(args, b"", state)
    with pytest.raises(ValueError, match="RecordBound"):
        state.publish("too-long", b"a" * (admission.LIMIT + 1))
    assert not (records / "too-long").exists()


@posix
@pytest.mark.parametrize(
    "script,reason",
    [
        ("import sys;sys.stdin.read();sys.exit(3)", "HelperFailed"),
        ("import sys;sys.stdin.read();sys.stdout.buffer.write(b'x'*" + str(admission.LIMIT + 1) + ")", "OutputBound"),
    ],
    ids=["nonzero", "overflow"],
)
def test_failed_helper_retains_bounded_output_and_joins_original_child(records, script, reason):
    state = admission.Attempt({"records": str(records)}, time.monotonic() + 5)
    with pytest.raises(ValueError, match=reason) as caught:
        admission.exchange_process([sys.executable, "-I", "-c", script], b"sample", state)
    receipt = caught.value.native_admission_helper
    assert receipt["cleanup_complete"] and receipt["returncode"] is not None
    assert receipt["stdout"]["bytes"] <= admission.LIMIT
    assert state.handles == [receipt]
    assert state.cleanup_deadline() == state.cleanup_deadline()


@posix
def test_failed_admission_reaps_child_and_publishes_only_the_primary_error(records, monkeypatch):
    end = time.monotonic() + 5
    config = {"records": str(records)}
    # The channel can kill the child as soon as it sees the malformed reply.
    # Flush the diagnostic first, then keep the child alive for the cleanup test.
    script = (
        "import sys\n"
        "sys.stderr.write('diagnostic')\n"
        "sys.stderr.flush()\n"
        "print('{}', flush=True)\n"
        "sys.stdin.buffer.read()\n"
    )
    cmd = [sys.executable, "-I", "-c", script]
    monkeypatch.setattr(admission, "prepare", lambda *_: ({}, cmd, end))
    with pytest.raises(ValueError, match="ClosedNativeAdmissionRecord") as caught:
        _WorkerChannel(Path(sys.executable).resolve(), 3, (), config)
    state = caught.value.native_admission_state
    assert state.cleanup_deadline() == caught.value.native_admission_cleanup_deadline
    receipt = admission.decode((records / "admission.json").read_bytes())
    assert receipt["primary_class"] == "ValueError" and receipt["returncode"] is not None
    assert not receipt["handed_off"] and not receipt["release_qualified"]
    assert (records / "native-ready-ack.bin").read_bytes() == b"{}\n"
    assert (records / "native-stderr.bin").read_bytes() == b"diagnostic"
    assert state.stderr_thread is not None and not state.stderr_thread.is_alive()
    assert not state.publication_errors


@posix
def test_pipe_write_preserves_attempt_and_timeout_progress(records):
    state = admission.Attempt({"records": str(records)}, time.monotonic() + 5)
    with subprocess.Popen(
        [sys.executable, "-I", "-c", "import sys;sys.stdin.buffer.read();sys.stderr.write('done')"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        state.drain_stderr(proc)
        admission.pipe_write(proc, b"ok", state.end, state.writes)
        with pytest.raises(ValueError, match="Deadline"):
            admission.pipe_write(proc, b"late", time.monotonic() - 1, state.writes)
        proc.stdin.close()
        assert proc.wait(timeout=5) == 0
        assert admission.finish_channel(proc, state, state.end)
        assert not admission.finish_channel(proc, state, state.end)
        assert state.publication_errors == ["FileExistsError"]
    first, late = state.writes
    assert first["completed_bytes"] == 2 and first["error_class"] is None
    assert late["completed_bytes"] == 0 and late["error_class"] == "ValueError"
    receipt = admission.decode((records / "native-terminal.json").read_bytes())
    assert receipt["cleanup_complete"] and receipt["stderr_observed"] == 4
    assert (records / "native-final-stderr.bin").read_bytes() == b"done"


@pytest.fixture
def channel_factory(records, monkeypatch):
    """Isolate the SDK pipe after handoff. The child only echoes synthetic request IDs."""
    script = """
import json, sys
for line in sys.stdin:
    msg=json.loads(line)
    closing = msg["command"]["op"]=="close"
    print(json.dumps(dict(id=msg["id"],ok=True,result=None if closing else "ack")),flush=True)
    if closing:
        break
"""
    channels = []

    def start(*, expired=False):
        config = {"records": str(records)}
        end = time.monotonic() + 5
        state = admission.Attempt(config, end)

        def simulated_handoff(child, *_):
            state.drain_stderr(child)
            state.writes.append({"test_handoff": True})
            return (time.monotonic() - 1 if expired else end), state

        monkeypatch.setattr(admission, "prepare", lambda *_: ({}, [sys.executable, "-I", "-c", script], end))
        monkeypatch.setattr(admission, "admit", simulated_handoff)
        channel = _WorkerChannel(Path(sys.executable).resolve(), 5, (), config)
        channels.append(channel)
        return channel, state

    yield start
    for channel in channels:
        channel.close()
        assert channel._process.returncode is not None
        assert not channel._thread.is_alive()


@posix
def test_first_init_is_recorded_exactly_once_and_graceful_close_is_terminal(records, channel_factory):
    channel, state = channel_factory()
    assert channel._call({"op": "init"}) == "ack"
    first = admission.decode((records / "first-init-attempt.json").read_bytes())
    frame = b'{"id":1,"command":{"op":"init"}}\n'
    assert first["bytes"] == first["accepted_bytes"] == len(frame)
    assert first["sha256"] == hashlib.sha256(frame).hexdigest() and first["flushed"]
    assert channel._call({"op": "status"}) == "ack"
    channel._close_gracefully(5)
    assert channel.cleanup_complete and state.init_recorded and state.writes[1:] == [first]
    assert admission.decode((records / "native-terminal.json").read_bytes())["returncode"] == 0


@posix
def test_expired_handoff_proves_no_initial_dispatch(records, channel_factory):
    from cigar_sdk.context import _WorkerTransportError

    channel, state = channel_factory(expired=True)
    with pytest.raises(_WorkerTransportError) as error:
        channel._call({"op": "init"})
    assert error.value.code == "Timeout" and error.value.dispatched is False
    assert len(state.writes) == 1 and not (records / "first-init-attempt.json").exists()
    channel.close()
    assert channel.cleanup_complete and channel._native_attempt is None
    with pytest.raises(_WorkerTransportError, match="Closed"):
        channel._exchange(b"unused\n", time.monotonic() + 1)
    with pytest.raises(_WorkerTransportError, match="Closed"):
        channel._close_gracefully(5)


@posix
def test_conflicting_init_receipt_never_retries_or_overwrites(records, channel_factory):
    from cigar_sdk.context import LocalContextError

    existing = records / "first-init-attempt.json"
    existing.write_bytes(b"prior evidence")
    channel, state = channel_factory()
    with pytest.raises(LocalContextError, match="Transport"):
        channel._call({"op": "init"})
    assert existing.read_bytes() == b"prior evidence"
    assert not channel.cleanup_complete and channel._process.returncode is not None
    assert admission.decode((records / "native-terminal.json").read_bytes())["cleanup_complete"] is False
    assert not state.init_recorded and len(state.writes) == 2
    assert state.writes[-1]["error_class"] == "FileExistsError" and state.writes[-1]["flushed"]
    assert state.publication_errors == ["FileExistsError"]


def test_secondary_cleanup_error_does_not_mask_handoff_failure(records, monkeypatch):
    config = {"records": str(records)}
    child = []

    def failed(proc, *_):
        child.append(proc)
        raise ValueError("primary")

    def cleanup(proc, *_):
        proc.stderr.close()
        raise OSError("secondary")

    cmd = [sys.executable, "-I", "-c", "import sys;sys.stdin.read()"]
    monkeypatch.setattr(admission, "prepare", lambda *_: ({}, cmd, time.monotonic() + 5))
    monkeypatch.setattr(admission, "admit", failed)
    monkeypatch.setattr(admission, "finish_failure", cleanup)
    with pytest.raises(ValueError, match="primary") as caught:
        _WorkerChannel(Path(sys.executable).resolve(), 5, (), config)
    assert caught.value.native_admission_cleanup_error == "OSError" and child[0].returncode is not None
