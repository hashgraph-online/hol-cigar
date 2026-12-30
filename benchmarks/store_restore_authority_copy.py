"""Owned same-actor pause/resume driver for a separately signed closed copy.

It controls synthetic local actors only. It neither authenticates the compactor
nor treats checkpoint files as evidence of live process ownership.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import time
from typing import Any, BinaryIO

import provider_process as observer
import provider_signed_bridge as bridge
import store_restore_authority_handoff as handoff


class OwnedAuthorityActor:
    def __init__(self, command: list[str], config: dict[str, Any], directory: Path,
                 environment: dict[str, str], *, upgrade_profile: bool = False) -> None:
        self.directory = directory
        self.started_ns = time.monotonic_ns()
        if upgrade_profile and ("upgrade_profile" not in config or "signed_copy_handoff" in config):
            raise ValueError("AuthorityUpgradeOwnedMode")
        self.end_ns = self.started_ns + (45_000_000_000 if upgrade_profile else 120_000_000_000)
        self.configuration = {**config, "directory": str(directory)} if upgrade_profile else {**config, "directory": str(directory), "signed_copy_handoff": {
            "schema": handoff.PROFILE, "nonce": os.urandom(32).hex(),
            "original_end_ns": str(self.end_ns)}}
        self.ready: dict[str, Any] | None = None
        self.finished = False
        self.reply: dict[str, Any] | None = None
        self.receipt: dict[str, Any] | None = None
        self.output: BinaryIO | None = None
        self.errors: BinaryIO | None = None
        self.child: subprocess.Popen[bytes] | None = None
        self.created_directory = False
        self.constructor_error_class: str | None = None
        self.command = command
        self.identity: dict[str, Any] | None = None
        try:
            handoff.private_directory(directory.parent)
            directory.mkdir(mode=0o700)
            self.created_directory = True
            self.output = os.fdopen(os.open(directory / "actor-stdout.json",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")
            self.errors = os.fdopen(os.open(directory / "actor-stderr.log",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")
            self.child = subprocess.Popen(command, cwd=directory, env=environment,
                stdin=subprocess.PIPE, stdout=self.output, stderr=self.errors, start_new_session=True)
            self.identity = bridge.identity_fields(observer.observe(self.process.pid,
                original_deadline=min(time.monotonic() + 5, self.end_ns / 1e9)))
            body = (json.dumps(self.configuration, separators=(",", ":"), allow_nan=False) + "\n").encode()
            if len(body) > 65536 or self.process.stdin is None:
                raise ValueError("AuthorityActorConfigurationBound")
            os.set_blocking(self.process.stdin.fileno(), False)
            with selectors.DefaultSelector() as selector:
                selector.register(self.process.stdin, selectors.EVENT_WRITE)
                offset = 0
                while offset < len(body):
                    self.check()
                    if selector.select(min(0.02, max(0, (self.end_ns - time.monotonic_ns()) / 1e9))):
                        try:
                            offset += os.write(self.process.stdin.fileno(), body[offset:])
                        except BlockingIOError:
                            pass
            self.process.stdin.close()
        except BaseException as error:
            self.constructor_error_class = type(error).__name__
            try:
                self.close()
            except BaseException as secondary:
                error.add_note("Owned actor cleanup secondary: " + type(secondary).__name__)
            raise

    @property
    def process(self) -> subprocess.Popen[bytes]:
        if self.child is None:
            raise ValueError("AuthorityActorOriginalHandleRequired")
        return self.child

    def terminal(self) -> bool:
        # Keep the original leader unreaped until final ownership cleanup.
        return os.waitid(os.P_PID, self.process.pid,
            os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

    def check(self) -> None:
        handoff.deadline(self.end_ns)
        if max((self.directory / name).stat().st_size for name in (
                "actor-stdout.json", "actor-stderr.log")) > 8 * 1024**2:
            raise ValueError("AuthorityActorOutputBound")

    def checkpoint(self) -> dict[str, Any]:
        if self.ready is not None:
            raise ValueError("AuthorityActorCheckpointConsumed")
        path = self.directory / "closed-ready.json"
        while not path.exists() or (not path.is_symlink() and path.stat().st_nlink == 2):
            self.check()
            if self.terminal():
                raise ValueError("AuthorityActorExitedBeforeCheckpoint")
            time.sleep(0.02)
        _, body = handoff.read_file(path, handoff.LIMIT, self.end_ns)
        ready = handoff.decode(body)
        if (set(ready) != {"schema", "nonce", "actor_pid", "old_epoch", "source",
                "closed_ns", "cleanup", "scope"} or ready["schema"] != "cigar.signed-copy-authority-closed.v1"
                or ready["nonce"] != self.configuration["signed_copy_handoff"]["nonce"]
                or type(ready["actor_pid"]) is not int or ready["actor_pid"] != self.process.pid):
            raise ValueError("AuthorityActorClosedCheckpointJoin")
        handoff.hex64(ready["old_epoch"])
        handoff.check_pin(ready["source"], self.end_ns,
                          expected_path=self.directory / "source/broker.sqlite3")
        if (self.terminal() or bridge.identity_fields(observer.observe(
                self.process.pid, original_deadline=min(time.monotonic() + 5, self.end_ns / 1e9))) != self.identity):
            raise ValueError("AuthorityActorOriginalIdentityDrift")
        self.ready = ready
        return ready

    def resume(self, signed_output: dict[str, Any], target: dict[str, Any]) -> None:
        if self.ready is None:
            raise ValueError("AuthorityActorCheckpointRequired")
        value = {"schema": "cigar.signed-copy-authority-resume.v1",
            "nonce": self.ready["nonce"], "actor_pid": self.process.pid,
            "source": self.ready["source"], "signed_output": signed_output, "target": target}
        handoff.resume(value, directory=self.directory, nonce=self.ready["nonce"],
            pid=self.process.pid, source=self.ready["source"], end_ns=self.end_ns)
        if self.terminal():
            raise ValueError("AuthorityActorOriginalProcessTerminal")
        handoff.publish(self.directory / "resume.json", value)

    def finish(self) -> dict[str, Any]:
        while not self.terminal():
            self.check()
            time.sleep(0.02)
        self.check()
        terminal = os.waitid(os.P_PID, self.process.pid,
            os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if terminal is None or terminal.si_code != os.CLD_EXITED or terminal.si_status != 0:
            raise ValueError("AuthorityActorOriginalTerminal")
        assert self.output is not None and self.errors is not None
        self.output.flush()
        self.errors.flush()
        _, raw = handoff.read_file(self.directory / "actor-stdout.json", handoff.LIMIT, self.end_ns)
        self.reply = json.loads(raw)
        if (self.ready is None or self.reply.get("status") != "ok"
                or self.reply["public_epochs"]["actor_pid"] != self.process.pid
                or self.reply["public_epochs"]["old"] != self.ready["old_epoch"]
                or self.reply["signed_copy_checkpoint"]["ready"] != self.ready):
            raise ValueError("AuthorityActorSameProcessEpochJoin")
        self.finished = True
        return self.reply

    def workers_closed(self) -> bool:
        reply = self.reply
        if reply is None:
            path = self.directory / "actor-stdout.json"
            try:
                if path.stat().st_size > handoff.LIMIT:
                    return False
                reply = json.loads(path.read_bytes())
            except (OSError, ValueError, TypeError):
                return False
        if type(reply) is not dict:
            return False
        if reply.get("owner_closed") is not True or reply.get("status") not in ("ok", "error"):
            return False
        epochs = reply.get("public_epochs", {})
        reopened = type(epochs) is dict and epochs.get("new") is not None
        expected = 2 if reopened else 1
        if reply.get("status") == "ok" and not reopened:
            return False
        rows = reply.get("owner_closures")
        if type(rows) is not list or len(rows) != expected or not all(
                type(row) is dict and row.get("complete") is True for row in rows):
            return False
        native = reply.get("worker_observations")
        if native is not None:
            return type(native) is list and len(native) == expected and all(type(row) is dict
                and row.get("streams_closed") is True and type(row.get("terminal")) is dict
                and row["terminal"].get("code") == 0 and row["terminal"].get("signal") is None for row in native)
        return all(row.get("worker_returncode") == 0 and row.get("reader_alive") is False
                   and row.get("streams_closed") is True for row in rows)

    def close(self) -> None:
        if self.receipt is not None:
            return
        start = time.monotonic_ns()
        end = start + 5_000_000_000
        primary: BaseException | None = None
        secondary: list[str] = []
        try:
            if self.child is not None and self.child.returncode is None:
                # Do not signal a known closed family. An outstanding/unknown
                # worker can require a signal even with an unreaped terminal
                # leader; failures stay failures, and the leader is still reaped.
                terminal = os.waitid(os.P_PID, self.process.pid,
                                     os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if terminal is None or not self.workers_closed():
                    os.killpg(self.process.pid, signal.SIGKILL)
        except BaseException as error:
            primary = error
        if self.child is not None and self.child.returncode is None:
            try:
                self.child.wait(timeout=max(0.001, (end - time.monotonic_ns()) / 1e9))
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    secondary.append(type(error).__name__)
        streams = (None if self.child is None else self.child.stdin, self.output, self.errors)
        for stream in streams:
            if stream is not None:
                try:
                    stream.close()
                except BaseException as error:
                    if primary is None:
                        primary = error
                    else:
                        secondary.append(type(error).__name__)
        finish = time.monotonic_ns()
        self.receipt = {"schema": "cigar.same-actor-authority-owned-disposition.v1", "argv": self.command,
            "pid": None if self.child is None else self.child.pid, "child_launched": self.child is not None,
            "constructor_error_class": self.constructor_error_class,
            "identity": self.identity, "work_started_ns": str(self.started_ns),
            "original_work_end_ns": str(self.end_ns), "cleanup_started_ns": str(start),
            "original_cleanup_end_ns": str(end), "finished_ns": str(finish),
            "returncode": None if self.child is None else self.child.returncode,
            "reaped": self.child is not None and self.child.returncode is not None,
            "streams_closed": all(stream is None or stream.closed for stream in streams),
            "error_class": None if primary is None else type(primary).__name__,
            "secondary_error_classes": secondary,
            "cleanup_complete": primary is None and (self.child is None or self.child.returncode is not None) and finish <= end,
            "known_workers_closed": self.child is not None and self.workers_closed(),
            "work_completed": self.finished,
            "output_scope": "observed live file sizes, not a hard filesystem sink bound",
            "scope": "owned actor handle/group and explicitly recorded workers; no unrecorded descendant absence claim"}
        if self.created_directory:
            try:
                handoff.publish(self.directory / "actor-disposition.json", self.receipt)
            except BaseException as error:
                if primary is None:
                    primary = error
        if primary is not None:
            raise primary
        if not self.receipt["cleanup_complete"]:
            raise ValueError("AuthorityActorOriginalCleanup")
