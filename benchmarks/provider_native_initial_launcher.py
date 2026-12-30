"""Direct ROOT-owned diagnostic native initial release; never acceptance."""
from __future__ import annotations

import base64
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
import endurance_clock_evidence
import process_observer
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_inventory as inventory
import provider_issuer
import provider_lineage as lineage
import provider_process as observer
import provider_signed_bridge as bridge

CLOCK = "posix-clock-monotonic.v1"
LIMIT = 65536


def run(issuer: provider_issuer.OriginalIssuer, registration_pin: dict[str, Any], records: Path) -> dict[str, Any]:
    """ROOT supplies its actual original issuer; no actor callback or authority bool."""
    bridge.require(sys.platform in ("darwin", "linux") and hasattr(time, "CLOCK_MONOTONIC"),
                   "NativeInitialPlatformUnsupported")
    bridge.require(type(issuer) is provider_issuer.OriginalIssuer and not issuer.closed and not issuer.failed
                   and not issuer.enrolled, "RootOriginalUnenrolledIssuerRequired")
    bridge.require(records.is_absolute() and records.resolve() == records and not records.exists(),
                   "RootExclusiveNativeRecordsRequired")
    records.mkdir(mode=0o700)
    framework_started = time.monotonic_ns()
    framework_end_ns = framework_started + 5_000_000_000
    framework_end = framework_end_ns / 1_000_000_000
    posix_started = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    posix_end = posix_started + 5_000_000_000
    child: subprocess.Popen[bytes] | None = None
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    lines = bytearray()
    receipt: dict[str, Any] = {"schema": "cigar.root-native-initial-diagnostic.v1", "clock_profile": CLOCK,
        "framework_started_ns": str(framework_started), "framework_deadline_ns": str(framework_end_ns),
        "posix_started_ns": str(posix_started), "posix_deadline_ns": str(posix_end),
        "observations": [], "input_frames": [], "release_started_ns": None, "work_started_ns": None,
        "cleanup_complete": False, "acceptance_authenticated": False, "release_qualified": False}
    primary: BaseException | None = None

    def deadline() -> None:
        inventory.deadline(framework_end)
        bridge.require(time.monotonic_ns() < framework_end_ns, "NativeOriginalFrameworkDeadline")
        bridge.require(time.clock_gettime_ns(time.CLOCK_MONOTONIC) < posix_end, "NativeOriginalPosixDeadline")

    def observe_original() -> dict[str, Any]:
        assert child is not None
        deadline()
        bridge.require(child.returncode is None, "NativeOriginalAlreadyReaped")
        state = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        bridge.require(state is None, "NativeOriginalNotLiveReserved")
        observed = lineage.observe_lineage(child.pid, os.getpid(), original_deadline=framework_end)
        bridge.require(bridge.identity_fields(observed["child"])["executable"] == registration["worker"]
                       and observed["child"]["argv"] == argv, "NativeRootRegisteredOriginalRequired")
        state = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        bridge.require(state is None and child.returncode is None, "NativeOriginalNotLiveReserved")
        receipt["observations"].append(observed)
        deadline()
        return observed

    def read_line(selected: selectors.BaseSelector, end: float) -> bytes:
        assert child is not None
        while True:
            inventory.deadline(end)
            if end == framework_end:
                deadline()
            if b"\n" in lines:
                index = lines.index(10) + 1
                value = bytes(lines[:index])
                del lines[:index]
                inventory.deadline(end)
                if end == framework_end:
                    deadline()
                return value
            for key, _ in selected.select(min(0.05, max(0, end - time.monotonic()))):
                chunk = os.read(key.fd, 4096)
                if not chunk:
                    selected.unregister(key.fileobj)
                    if key.data == "stdout":
                        raise ValueError("NativeOriginalEOF")
                    continue
                target = buffers[key.data]
                overflow = len(target) + len(chunk) > LIMIT
                target.extend(chunk[:max(0, LIMIT - len(target))])
                if overflow:
                    receipt["output_truncated"] = True
                    raise ValueError("NativeOriginalOutputBound")
                if key.data == "stdout":
                    lines.extend(chunk)

    def write_frame(frame: bytes) -> None:
        assert child is not None and child.stdin is not None
        bridge.require(len(frame) <= LIMIT, "NativeOriginalInputBound")
        offset = 0
        with selectors.DefaultSelector() as writer:
            writer.register(child.stdin, selectors.EVENT_WRITE)
            while offset < len(frame):
                deadline()
                if writer.select(min(0.05, max(0, framework_end - time.monotonic()))):
                    offset += os.write(child.stdin.fileno(), frame[offset:offset + 4096])
        receipt["input_frames"].append({"bytes": len(frame), "sha256": hashlib.sha256(frame).hexdigest(),
                                        "body_hex": frame.hex(), "completed_ns": str(time.monotonic_ns())})
        deadline()

    try:
        registration = replay.read(registration_pin, framework_end)
        inventory.closed(registration, {"schema", "case", "worker", "mode", "inventories"})
        bridge.require(registration["schema"] == "cigar.native-initial-diagnostic-registration.v1"
                       and registration["mode"] in ("--graph", "--broker"), "NativeRootRegistrationRequired")
        bridge.checksum(registration["case"])
        bridge.descriptor(registration["worker"])
        bridge.require(bridge.binding(Path(registration["worker"]["path"]), framework_end) == registration["worker"],
                       "NativeRootWorkerOriginRequired")
        issuer.revalidate_original_input(framework_end)
        public = base64.b64decode(issuer.ready["public_spki"], validate=True)
        bridge.require(len(public) == 44 and public[:12].hex() == "302a300506032b6570032100", "NativeRootEd25519SpkiRequired")
        nonce = os.urandom(32).hex()
        argv = [registration["worker"]["path"], "--native-initial-root-signed-v1", public[12:].hex(),
                registration["case"], nonce, CLOCK, str(posix_end), registration["mode"]]
        deadline()
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, env={"PATH": "/usr/bin:/bin", "LANG": "C", "TZ": "UTC"})
        receipt.update(pid=child.pid, argv=argv)
        assert child.stdin is not None and child.stdout is not None and child.stderr is not None
        for stream in (child.stdin, child.stdout, child.stderr):
            os.set_blocking(stream.fileno(), False)
        with selectors.DefaultSelector() as selected:
            selected.register(child.stdout, selectors.EVENT_READ, "stdout")
            selected.register(child.stderr, selectors.EVENT_READ, "stderr")
            ready = acceptance.decode(read_line(selected, framework_end), maximum=LIMIT)
            inventory.closed(ready, {"schema", "pid", "parent_pid", "argv_sha256", "case", "nonce", "role",
                                    "ordinal", "mode", "clock_profile", "original_deadline_ns", "acceptance_authenticated"})
            expected = {"schema": "cigar.native-initial-ready.v1", "pid": child.pid, "parent_pid": os.getpid(),
                "argv_sha256": hashlib.sha256(bridge.canonical(argv)[:-1]).hexdigest(), "case": registration["case"],
                "nonce": nonce, "role": "native-initial", "ordinal": 0, "mode": registration["mode"],
                "clock_profile": CLOCK, "original_deadline_ns": str(posix_end), "acceptance_authenticated": False}
            deadline()
            bridge.require(ready == expected, "NativeOriginalReadyBindingRequired")
            receipt["ready"] = ready
            pre = observe_original()
            bridge.require(bridge.binding(Path(registration_pin["path"]), framework_end) == registration_pin,
                           "NativeRootRegistrationDrift")
            request = {"schema": "cigar.child-authentication-request.v2", "registration": registration_pin,
                "case": registration["case"], "role": "native-initial", "ordinal": 0,
                "child": bridge.identity_fields(pre["child"]), "parent": bridge.identity_fields(pre["parent"]),
                "nonce": nonce, "started_ns": str(framework_started), "expiry_ns": str(framework_end_ns),
                "inventories": registration["inventories"]}
            bridge.request(request)
            policy = {"schema": "cigar.root-signed-observation-policy.v1", "scope": "signed-observation-only",
                "acceptance_enabled": False, "platform": sys.platform, "provider": issuer.program,
                "provider_identity": issuer.original, "node": issuer.node,
                "verifier": bridge.binding(Path(bridge.__file__).resolve().with_name("provider_verify.mjs"), framework_end),
                "sources": [], "inventories": registration["inventories"], "allowed": [bridge.request_binding(request)],
                "started_ns": str(framework_started), "expiry_ns": request["expiry_ns"], "max_requests": 1}
            paths = {Path(bridge.__file__).resolve(), Path(issuer.program["path"]), Path(policy["verifier"]["path"])}
            for module in (inventory, lineage, observer, process_observer, endurance_clock_evidence,
                           provider_issuer, gates, replay, acceptance):
                filename = module.__file__
                bridge.require(type(filename) is str, "NativeRootSourceUnavailable")
                assert filename is not None
                paths.add(Path(filename).resolve())
            paths.add(Path(__file__).resolve())
            policy["sources"] = [bridge.binding(path, framework_end) for path in sorted(paths)]
            policy_pin = gates.publish(records / "policy.json", policy, original_deadline=framework_end)
            bootstrap = {"schema": "cigar.root-public-observation-bootstrap.v1", "scope": policy["scope"],
                "acceptance_enabled": False, "policy_sha256": policy_pin["sha256"], "key_sha256": issuer.ready["key_sha256"],
                "public_spki": issuer.ready["public_spki"], "provider_identity": issuer.original}
            enrollment = issuer.enroll(policy_sha256=policy_pin["sha256"], requests=[request],
                                      expiry_ns=request["expiry_ns"], deadline=framework_end)
            signed = issuer.issue_native_initial(request, deadline=framework_end)
            inventory.closed(signed, {"schema", "envelope", "native_signature", "native_message_sha256"})
            bridge.require(signed["schema"] == "cigar.original-issuer-native-initial.v1"
                           and type(signed["native_signature"]) is str and len(signed["native_signature"]) == 128
                           and all(c in "0123456789abcdef" for c in signed["native_signature"]),
                           "NativeRootSignedPacketRequired")
            message = "\n".join(["cigar.native-initial-release.v1", str(child.pid), str(os.getpid()),
                ready["argv_sha256"], registration["case"], nonce, "native-initial", "0", registration["mode"],
                CLOCK, str(posix_end), ""]).encode("ascii")
            bridge.require(signed["native_message_sha256"] == hashlib.sha256(message).hexdigest(),
                           "NativeRootSignedMessageRequired")
            verifier = bridge.RootPinnedVerifier(Path(policy_pin["path"]), policy_sha256=policy_pin["sha256"],
                key_sha256=bootstrap["key_sha256"], bootstrap=bootstrap, deadline=framework_end)
            proof = verifier.verify(signed["envelope"], request, deadline=framework_end)
            receipt["proof_verified_ns"] = str(time.monotonic_ns())
            post = observe_original()
            bridge.require(bridge.identity_fields(post["child"]) == request["child"]
                           and bridge.identity_fields(post["parent"]) == request["parent"], "NativeOriginalChangedAfterSignature")
            receipt.update(enrollment=enrollment, signed=signed, proof=proof, request=request, bootstrap=bootstrap)
            issuer.close(deadline=framework_end)
            deadline()
            receipt["release_started_ns"] = str(time.monotonic_ns())
            write_frame(signed["native_signature"].encode("ascii") + b"\n")
            ack = acceptance.decode(read_line(selected, framework_end), maximum=LIMIT)
            expected["schema"] = "cigar.native-initial-released.v1"
            del expected["parent_pid"]
            deadline()
            bridge.require(ack == expected, "NativeOriginalReleaseAckRequired")
            receipt["ack"] = ack
            deadline()
            receipt["work_started_ns"] = str(time.monotonic_ns())
            init = {"op": "init", "domain": "native-diagnostic"} if registration["mode"] == "--graph" else {"op": "init", "domain": "native-diagnostic", "transport": {}}
            write_frame(bridge.canonical({"id": 1, "command": init}))
            result = acceptance.decode(read_line(selected, framework_end), maximum=LIMIT)
            deadline()
            succeeded = result.get("ok") is True if registration["mode"] == "--graph" else (
                type(result.get("outcome")) is dict and result["outcome"].get("status") == "ok")
            bridge.require(result.get("id") == 1 and succeeded, "NativeOriginalWorkReplyRequired")
            receipt["work_reply"] = result
    except BaseException as error:
        primary = error
        receipt.update(primary_error_class=type(error).__name__, primary_error=str(error)[:128])
        if isinstance(error, bridge.OwnedFailure):
            receipt["verifier_failure"] = error.receipt
    finally:
        cleanup_end = time.monotonic() + 5
        cleanup_errors = []
        if child is not None:
            cleanup_stages: list[dict[str, Any]] = []
            def cleanup_failure(stage: str, error: BaseException) -> None:
                cleanup_errors.append(type(error).__name__)
                cleanup_stages.append({"stage": stage, "error_class": type(error).__name__,
                                       "errno": getattr(error, "errno", None)})
            try:
                if child.stdin is not None:
                    child.stdin.close()
            except BaseException as error:
                cleanup_failure("stdin-close", error)
            # Reap an already exited original first. A probe/signal failure must
            # never bypass the independently retained Popen wait.
            timed_out = False
            try:
                child.wait(timeout=min(1, max(0.001, cleanup_end - time.monotonic())))
            except subprocess.TimeoutExpired:
                timed_out = True
                cleanup_stages.append({"stage": "initial-wait", "error_class": "TimeoutExpired", "errno": None})
            except BaseException as error:
                cleanup_failure("initial-wait", error)
            if timed_out:
                try:
                    inventory.deadline(cleanup_end)
                    state = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    bridge.require(state is None or state.si_pid == child.pid, "NativeOriginalWaitIdentityRequired")
                    if state is None or state.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                        os.killpg(child.pid, signal.SIGKILL)
                        receipt["original_group_killed"] = True
                except BaseException as error:
                    cleanup_failure("reserved-probe-or-signal", error)
            if child.returncode is None:
                try:
                    inventory.deadline(cleanup_end)
                    child.wait(timeout=max(0.001, cleanup_end - time.monotonic()))
                except BaseException as error:
                    cleanup_failure("final-original-wait", error)
            receipt["returncode"] = child.returncode
            receipt["cleanup_stages"] = cleanup_stages
            try:
                with selectors.DefaultSelector() as selected:
                    for name, cleanup_reader in (("stdout", child.stdout), ("stderr", child.stderr)):
                        if cleanup_reader is not None and not cleanup_reader.closed:
                            selected.register(cleanup_reader, selectors.EVENT_READ, name)
                    while selected.get_map() and time.monotonic() < cleanup_end:
                        for key, _ in selected.select(min(0.05, max(0, cleanup_end - time.monotonic()))):
                            chunk = os.read(key.fd, 4096)
                            if not chunk:
                                selected.unregister(key.fileobj)
                            elif len(buffers[key.data]) + len(chunk) <= LIMIT:
                                buffers[key.data].extend(chunk)
                            else:
                                buffers[key.data].extend(chunk[:max(0, LIMIT - len(buffers[key.data]))])
                                receipt["output_truncated"] = True
                                cleanup_errors.append("NativeOutputOverflow")
                                selected.unregister(key.fileobj)
                    if selected.get_map():
                        cleanup_errors.append("NativeStreamJoinDeadline")
            except BaseException as error:
                cleanup_errors.append(type(error).__name__)
            for cleanup_stream in (child.stdin, child.stdout, child.stderr):
                if cleanup_stream is not None:
                    try:
                        cleanup_stream.close()
                    except BaseException as error:
                        cleanup_errors.append(type(error).__name__)
        receipt.update(cleanup_errors=cleanup_errors, cleanup_complete=child is not None
                       and child.returncode is not None and not cleanup_errors and not receipt.get("output_truncated", False))
        try:
            issuer.dispose()
        except BaseException as error:
            receipt["issuer_cleanup_error"] = type(error).__name__
            if primary is None:
                primary = error
        receipt["issuer_receipt"] = issuer.receipt
        receipt["issuer_frames"] = issuer.records
        if primary is None:
            try:
                bridge.require(receipt["cleanup_complete"] and issuer.receipt["cleanup_complete"]
                               and receipt.get("returncode") == 0, "NativeOriginalCleanupRequired")
            except BaseException as error:
                primary = error
        if primary is not None:
            receipt.update(primary_error_class=type(primary).__name__, primary_error=str(primary)[:128])
            setattr(primary, "native_initial_diagnostic", receipt)
        publication_end = time.monotonic() + 5
        try:
            streams = {}
            for name, data in buffers.items():
                path = records / (name + ".log")
                inventory.deadline(publication_end)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                streams[name] = bridge.binding(path, publication_end)
            receipt["streams"] = streams
            if isinstance(primary, bridge.OwnedFailure):
                failed_streams = {}
                for name, failed_body in (("stdout", primary.stdout), ("stderr", primary.stderr)):
                    bridge.require(len(failed_body) <= LIMIT, "NativeVerifierFailureOutputBound")
                    inventory.deadline(publication_end)
                    path = records / ("verifier-failed-" + name + ".log")
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(failed_body)
                    failed_streams[name] = bridge.binding(path, publication_end)
                receipt["verifier_failed_streams"] = failed_streams
            pin = gates.publish(records / "terminal.json", receipt, original_deadline=publication_end)
            receipt["terminal_pin"] = pin
        except BaseException as error:
            receipt["publication_error_class"] = type(error).__name__
            if primary is None:
                primary = error
        if primary is not None:
            setattr(primary, "native_initial_diagnostic", receipt)
    if primary is not None:
        raise primary
    return receipt
