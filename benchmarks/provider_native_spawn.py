"""Python actor-owned original native adapter, before any SDK reader thread.

Diagnostic route only. ROOT must deliver the window through an already admitted
actor bootstrap. This module never creates authority from a callback result.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time
from typing import Any

import durable_acceptance as acceptance
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_inventory as inventory
import provider_native_delegate as delegate
import provider_signed_bridge as bridge


def run(window: dict[str, Any], init_frame: bytes, records: Path,
        verification_source: dict[str, Any]) -> dict[str, Any]:
    bridge.require(sys.platform in ("darwin", "linux"), "NativeSpawnPlatformUnsupported")
    bridge.require(window["schema"] == "cigar.root-native-window-bootstrap.v1"
                   and window["scope"] == "signed-observation-only" and window["acceptance_enabled"] is False
                   and window["actor"]["pid"] == os.getpid(), "RootNativeActorBootstrapRequired")
    started = bridge.ns(window["framework_started_ns"])
    end_ns = bridge.ns(window["framework_deadline_ns"])
    bridge.require(0 < end_ns - started <= 5_000_000_000, "RootNativeOriginalWindowRequired")
    end = bridge.caller_deadline(end_ns / 1_000_000_000)
    bridge.require(type(init_frame) is bytes and 0 < len(init_frame) <= bridge.LIMIT
                   and init_frame.endswith(b"\n"), "NativeTypedInitFrameRequired")
    bridge.require(records.is_absolute() and records.resolve() == records, "NativeRecordsCanonicalRequired")
    records.mkdir(mode=0o700)
    child: subprocess.Popen[bytes] | None = None
    primary: BaseException | None = None
    receipt: dict[str, Any] = {"schema": "cigar.python-owned-native-diagnostic.v1",
        "acceptance_authenticated": False, "release_qualified": False, "pid": None,
        "returncode": None, "first_write_ns": None, "input_frames": [], "verifier": None}
    receipt["input_attempts"] = []
    receipt["observed_bytes"] = {"stdout": 0, "stderr": 0}
    receipt["output_truncated"] = False
    output = bytearray()
    error_output = bytearray()
    cleanup_errors: list[str] = []
    failed_verifier: bridge.OwnedFailure | None = None
    pending = bytearray()

    def read_line(selected: selectors.BaseSelector) -> bytes:
        while True:
            inventory.deadline(end)
            newline = pending.find(b"\n")
            if newline >= 0:
                body = bytes(pending[:newline + 1])
                del pending[:newline + 1]
                return body
            for key, _ in selected.select(min(0.05, max(0, end - time.monotonic()))):
                chunk = os.read(key.fd, 4096)
                if not chunk:
                    selected.unregister(key.fileobj)
                    bridge.require(key.data != "stdout", "NativeOriginalEarlyEOF")
                elif key.data == "stdout":
                    receipt["observed_bytes"]["stdout"] += len(chunk)
                    prefix = chunk[:max(0, bridge.LIMIT - len(output))]
                    output.extend(prefix)
                    pending.extend(prefix)
                    if len(prefix) != len(chunk):
                        receipt["output_truncated"] = True
                        raise ValueError("NativeOutputBound")
                else:
                    receipt["observed_bytes"]["stderr"] += len(chunk)
                    prefix = chunk[:max(0, bridge.LIMIT - len(error_output))]
                    error_output.extend(prefix)
                    if len(prefix) != len(chunk):
                        receipt["output_truncated"] = True
                        raise ValueError("NativeOutputBound")

    try:
        capsule = bridge.load_capsule(verification_source, end)
        child = subprocess.Popen(window["command"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, shell=False, close_fds=True, bufsize=0)
        receipt["pid"] = child.pid
        assert child.stdout is not None and child.stdin is not None and child.stderr is not None
        os.set_blocking(child.stdout.fileno(), False)
        os.set_blocking(child.stderr.fileno(), False)
        os.set_blocking(child.stdin.fileno(), False)
        with selectors.DefaultSelector() as selected:
            selected.register(child.stdout, selectors.EVENT_READ, "stdout")
            selected.register(child.stderr, selectors.EVENT_READ, "stderr")
            ready_raw = read_line(selected)
            ready = acceptance.decode(ready_raw, maximum=bridge.LIMIT)
            bridge.require(ready["schema"] == "cigar.native-initial-ready.v1" and ready["pid"] == child.pid
                           and ready["parent_pid"] == os.getpid() and ready["case"] == window["case"]
                           and ready["nonce"] == window["nonce"] and ready["mode"] == window["command"][7]
                           and ready["clock_profile"] == "posix-clock-monotonic.v1"
                           and ready["original_deadline_ns"] == window["posix_deadline_ns"],
                           "OriginalNativeReadyBindingRequired")
            admission = delegate.request_delegate(Path(window["socket"]), tuple(window["socket_pin"]),
                window["root_identity"], window["nonce"], window["case"], child.pid, window["actor"], 0, end=end)
            record = replay.read(admission["proof"], end)
            bridge.require(record["bootstrap"]["public_spki"] == window["public_spki"]
                           and record["bootstrap"]["key_sha256"] == window["key_sha256"]
                           and record["bootstrap"]["provider_identity"] == window["provider_identity"],
                           "RootNativeWindowKeyRequired")
            verify_body = {"schema": "cigar.recorded-signature-replay.v1", "envelope": record["envelope"],
                "request": record["request"], "public_spki": window["public_spki"],
                "policy_sha256": record["bootstrap"]["policy_sha256"], "key_sha256": window["key_sha256"],
                "now_ns": str(time.monotonic_ns()), "expected_node": window["provider_node"],
                "expected_verifier": verification_source}
            _, verifier = bridge.run_capsule(window["provider_node"], verification_source, capsule,
                bridge.canonical(verify_body), timeout=end - time.monotonic())
            receipt["verifier"] = verifier
            inventory.deadline(end)
            signed = record["native_release"]
            bridge.require(signed["envelope"] == record["envelope"], "NativeEnvelopeJoinRequired")
            message = "\n".join(["cigar.native-initial-release.v1", str(child.pid), str(os.getpid()),
                ready["argv_sha256"], window["case"], window["nonce"], "native-initial", "0",
                window["command"][7], "posix-clock-monotonic.v1", window["posix_deadline_ns"], ""]).encode("ascii")
            bridge.require(hashlib.sha256(message).hexdigest() == signed["native_message_sha256"],
                           "NativeSignedMessageBindingRequired")
            inventory.deadline(end)
            bridge.require(time.clock_gettime_ns(time.CLOCK_MONOTONIC) < int(window["posix_deadline_ns"])
                           and time.monotonic_ns() < end_ns, "OriginalNativeWindowExpired")
            state = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            bridge.require(state is None, "NativeExitedBeforeFirstInput")
            body = signed["native_signature"].encode("ascii") + b"\n" + init_frame
            bridge.require(len(body) <= bridge.LIMIT, "NativeCombinedInputBound")
            receipt["first_write_ns"] = str(time.monotonic_ns())
            completed = 0
            attempt: dict[str, Any] = {"frame_hex": body.hex(), "started_ns": receipt["first_write_ns"],
                                       "completed_bytes": 0, "complete": False, "error_class": None}
            receipt["input_attempts"].append(attempt)
            try:
                with selectors.DefaultSelector() as writer:
                    writer.register(child.stdin, selectors.EVENT_WRITE)
                    while completed < len(body):
                        inventory.deadline(end)
                        if writer.select(min(0.05, max(0, end - time.monotonic()))):
                            try:
                                written = os.write(child.stdin.fileno(), body[completed:])
                                bridge.require(written > 0, "NativeInputZeroWrite")
                                completed += written
                                attempt["completed_bytes"] = completed
                            except BlockingIOError:
                                continue
                attempt["complete"] = True
            except BaseException as error:
                attempt["error_class"] = type(error).__name__
                raise
            finally:
                attempt["finished_ns"] = str(time.monotonic_ns())
            receipt["input_frames"].append(body.hex())
            ack_raw = read_line(selected)
            ack = acceptance.decode(ack_raw, maximum=bridge.LIMIT)
            bridge.require(ack["schema"] == "cigar.native-initial-released.v1" and ack["pid"] == child.pid
                           and ack["case"] == window["case"] and ack["nonce"] == window["nonce"],
                           "NativeOriginalReleaseAckRequired")
            init_raw = read_line(selected)
            result = acceptance.decode(init_raw, maximum=bridge.LIMIT)
            bridge.require(result.get("id") == 1 and (result.get("ok") is True
                or result.get("outcome", {}).get("status") == "ok"), "NativeOriginalInitRequired")
            inventory.deadline(end)
            receipt.update(admission=admission, ready=ready, ack=ack, init=result)
    except BaseException as error:
        primary = error
        if isinstance(error, bridge.OwnedFailure):
            failed_verifier = error
            receipt["verifier_failure"] = error.receipt
    finally:
        cleanup_end = time.monotonic() + 5
        if child is not None:
            try:
                assert child.stdin is not None
                child.stdin.close()
            except BaseException as error:
                cleanup_errors.append(type(error).__name__)
            try:
                child.wait(timeout=min(1, max(0.001, cleanup_end - time.monotonic())))
            except subprocess.TimeoutExpired:
                try:
                    os.kill(child.pid, signal.SIGKILL)
                except BaseException as error:
                    cleanup_errors.append(type(error).__name__)
            except BaseException as error:
                cleanup_errors.append(type(error).__name__)
            try:
                if child.returncode is None:
                    child.wait(timeout=max(0.001, cleanup_end - time.monotonic()))
            except BaseException as error:
                cleanup_errors.append(type(error).__name__)
            receipt["returncode"] = child.returncode
            for stream, retained in ((child.stdout, output), (child.stderr, error_output)):
                if stream is not None:
                    try:
                        while time.monotonic() < cleanup_end:
                            chunk = stream.read(4096)
                            if chunk is None:
                                time.sleep(0.001)
                                continue
                            if not chunk:
                                break
                            name = "stdout" if stream is child.stdout else "stderr"
                            receipt["observed_bytes"][name] += len(chunk)
                            prefix = chunk[:max(0, bridge.LIMIT - len(retained))]
                            retained.extend(prefix)
                            if len(prefix) != len(chunk):
                                receipt["output_truncated"] = True
                                raise ValueError("NativeOutputBound")
                    except BaseException as error:
                        cleanup_errors.append(type(error).__name__)
                    finally:
                        try:
                            stream.close()
                        except BaseException as error:
                            cleanup_errors.append(type(error).__name__)
        receipt["cleanup_errors"] = cleanup_errors
        receipt["cleanup_complete"] = child is not None and child.returncode is not None and not cleanup_errors and not receipt["output_truncated"]
        if primary is None and not receipt["cleanup_complete"]:
            primary = ValueError("NativeOriginalCleanupRequired")
        publication_end = time.monotonic() + 5
        try:
            streams = {}
            for name, body in (("stdout", bytes(output)), ("stderr", bytes(error_output))):
                inventory.deadline(publication_end)
                path = records / (name + ".log")
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(body)
                streams[name] = bridge.binding(path, publication_end)
            receipt.update(streams=streams, completed=primary is None,
                           primary_error=type(primary).__name__ if primary is not None else None)
            if failed_verifier is not None:
                failed_streams = {}
                for name, body in (("stdout", failed_verifier.stdout), ("stderr", failed_verifier.stderr)):
                    bridge.require(len(body) <= bridge.LIMIT, "NativeFailedVerifierOutputBound")
                    inventory.deadline(publication_end)
                    path = records / ("verifier-failed-" + name + ".log")
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(body)
                    failed_streams[name] = bridge.binding(path, publication_end)
                receipt["verifier_failed_streams"] = failed_streams
            gates.publish(records / "terminal.json", receipt, original_deadline=publication_end)
        except BaseException as error:
            if primary is None:
                primary = error
            else:
                setattr(primary, "native_publication_error", type(error).__name__)
        if primary is not None:
            setattr(primary, "native_relay_diagnostic", receipt)
    if primary is not None:
        raise primary
    return receipt
