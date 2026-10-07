"""Installed Python SDK actor for the bounded local compact workflow.

This development actor is not an acceptance-controller registration. Original
process handles and the shared monitor own every native/protocol observation.
"""
from __future__ import annotations

import contextlib
import importlib
import io
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback
from typing import Any, cast
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compact_workflow_control import HELPERS, config, path_for
from compact_workflow_authority import Authority

sys.path.insert(0, str(HELPERS))
from durable_acceptance import MAX_RUNTIME_FILE, binding, decode
from durable_acceptance_actor import mutate, seed
from durable_acceptance_compaction import compact_closed, private_bytes
from durable_acceptance_controller import python_maintenance, stop_original_child
from durable_acceptance_fixture import encoded, expected_state
from durable_acceptance_protocol import mutation
from durable_acceptance_resources import ResourceClient, publish


class ObservedOwner:
    def __init__(self, owner: Any, handle: Any, role: str, actor: Actor) -> None:
        self.owner, self.handle, self.role, self.actor = owner, handle, role, actor
        self.closed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self.owner, name)

    def close(self) -> None:
        if self.closed:
            return
        record: dict[str, Any] = {"role": self.role, "pid": self.handle.pid, "status": "pending"}
        seal_requested = self.actor.seal_role == self.role
        if seal_requested:
            self.actor.seal_role = None
        record["sealing_requested"] = seal_requested
        self.actor.result["owners"].append(record)
        primary = None
        try:
            self.actor.resources.begin_terminal(self.role, self.handle)
        except Exception as error:
            primary = error
            record["closing_error_class"] = type(error).__name__
        try:
            birth_id = self.actor.resources.identities[self.role]["birth_id"]
            self.owner.close()
            self.closed = True
            self.actor.resources.terminal(self.role, self.handle)
            record.update(status="closed", returncode=self.handle.returncode)
            if primary is None and seal_requested:
                record["sealing"] = self.actor.protocol("seal", {"role": self.role, "pid": self.handle.pid,
                    "birth_id": birth_id, "returncode": self.handle.returncode,
                    "terminal_serial": self.actor.resources.serial - 1})
        except Exception as error:
            record["cleanup_error_class"] = type(error).__name__
            primary = primary or error
        if primary is not None:
            raise primary


class Actor:
    def __init__(self, value: dict[str, Any], config_path: Path, digest: str) -> None:
        self.value, self.config_path, self.digest = value, config_path, digest
        self.output = Path(value["output"])
        self.original_spawn = subprocess.Popen
        self.python = binding(Path(sys.executable).resolve(), maximum=MAX_RUNTIME_FILE)
        if self.python != value["runtime"]:
            raise ValueError("RegisteredInstalledPythonMismatch")
        self.resources = ResourceClient(self.output / "resources", {
            "interval_ns": 100_000_000, "max_gap_ns": 5_000_000_000,
            "max_records": 10_000, "max_bytes": 32 * 1024**2,
            "deadline_ns": 310_000_000_000, "actor_pid": os.getpid(), "actor_executable": self.python,
            "pressure": {"specification": {"timeout_ns": 1_000_000_000}, "output": str(self.output / "unused-pressure")},
        }, python=value["snapshot_python"], private_controls=True)
        self.result: dict[str, Any] = {"schema": "cigar.compact-workflow-development-result.v1",
            "runtime": "python", "mode": value["mode"], "status": "pending", "owners": [],
            "protocols": [], "updates": [], "snapshots": [], "acceptance_qualified": False,
            "performance_qualified": False, "release_qualified": False}
        self.serial = 0
        self.seal_role: str | None = None
        self.handles: list[Any] = []
        self.admitted: dict[str, Any] = {"schedule_profile": "compact-copy-maintenance-resume.v4",
            "execution": {"compacted_store_directory": str(path_for(value, "output"))},
            "config": {"variant": "candidate" if value["mode"] == "sqlite-rows.v1" else "reference"}}

    def spawn_owner(self, *args: Any, **kwargs: Any) -> Any:
        child = self.original_spawn(*args, **kwargs)
        command = args[0] if args else kwargs.get("args")
        if type(command) in (list, tuple) and command and str(command[0]) == self.value["worker"]["path"]:
            self.handles.append(child)
            role = ("native-initial", "native-maintenance", "native-final")[len(self.handles) - 1] if len(self.handles) <= 3 else None
            try:
                if role is None:
                    raise ValueError("UnexpectedDevelopmentOwnerSpawn")
                self.resources.register(role, child, self.value["worker"])
            except BaseException:
                stop_original_child(child)
                raise
        return child

    def wrap(self, owner: Any) -> ObservedOwner:
        if not self.handles:
            raise ValueError("OriginalDevelopmentOwnerRequired")
        index = len(self.handles) - 1
        return ObservedOwner(owner, self.handles[index], ("native-initial", "native-maintenance", "native-final")[index], self)

    def protocol(self, operation: str, arguments: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        role = f"protocol-{self.serial}"
        prefix = self.output / f"protocol-{self.serial}-{operation}"
        self.serial += 1
        body = encoded({"config": str(self.config_path), "config_sha256": self.digest,
                        "operation": operation, "arguments": arguments})
        private_bytes(prefix.with_suffix(".request.json"), body, 4 * 1024**2)
        gate = prefix.with_suffix(".spawn-gate.json")
        child = None
        record: dict[str, Any] = {"role": role, "operation": operation, "status": "pending"}
        self.result["protocols"].append(record)
        try:
            with prefix.with_suffix(".stdout").open("xb") as stdout, prefix.with_suffix(".stderr").open("xb") as stderr:
                child = self.original_spawn([self.value["snapshot_python"], "-I", "-B", self.value["control"],
                    "--protocol-gated", str(gate)], stdin=subprocess.PIPE, stdout=stdout, stderr=stderr)
                record["pid"] = child.pid
                identity = self.resources.register(role, child, self.value["snapshot_runtime"])
                publish(gate, {"pid": child.pid, "parent_pid": os.getpid(), "identity": identity,
                    "monitor_directory": str(self.resources.directory), "role": role,
                    "completion_profile": "compact-copy-maintenance-resume.v4"})
                timeout = 60 if deadline is None else deadline - time.monotonic()
                if timeout <= 0:
                    raise ValueError("DevelopmentProtocolDeadline")
                child.communicate(body, timeout=timeout)
                self.resources.terminal(role, child)
                record.update(returncode=child.returncode, status="terminal")
            if child.returncode != 0:
                raise ValueError("DevelopmentProtocolRefused")
            if prefix.with_suffix(".stdout").stat().st_size > 4 * 1024**2 or prefix.with_suffix(".stderr").stat().st_size > 128 * 1024:
                raise ValueError("DevelopmentProtocolOutputBound")
            return cast(dict[str, Any], decode(prefix.with_suffix(".stdout").read_bytes(), maximum=4 * 1024**2))
        finally:
            if child is not None and child.returncode is None:
                stop_original_child(child)
                record["cleanup_returncode"] = child.returncode

    def __call__(self, owner: Any, label: str, applied: int, counter: int | None) -> dict[str, Any]:
        store = "source" if label == "source-closed" or (applied <= 14 and label not in ("compacted-closed", "maintenance-after")) else "output"
        sequence = 20 if label in ("source-closed", "compacted-closed") else 21 if label == "maintenance-after" else 6 + applied + (1 if applied > 14 else 0)
        result = self.protocol("capture", {"store": store, "label": label, "applied": applied, "sequence": sequence})
        self.result["snapshots"].append({"label": label, "applied": applied, "result": result})
        return result

    def compact(self, options: dict[str, Any], value: dict[str, Any], domain: str) -> dict[str, Any]:
        deadline = time.monotonic() + 60
        def independently(request: dict[str, Any], directory: Path) -> dict[str, Any]:
            return self.protocol("verify", {"request": request}, deadline=deadline)
        return cast(dict[str, Any], compact_closed(self.value["compactor"], path_for(self.value, "source"), path_for(self.value, "output"),
            self.output / "compaction", expected_state(value, domain, 14), domain, self.value["mode"],
            self.value["storage_bounds"]["max_database_bytes"], self.resources, independently,
            spawn=self.original_spawn, graph=options.get("graph"), retention=options.get("retention"), deadline=deadline))

    def activation_check(self) -> dict[str, Any]:
        action = decode((self.output / "compaction/action.json").read_bytes(), maximum=4 * 1024**2)
        return self.protocol("activation", {"action": action})

    def maintenance(self, operation: str, source: str, destination: str) -> None:
        """Run the actual installed CLI parser/serializer/reply validator."""
        cli = importlib.import_module("cigar_sdk.store_cli")
        original_execute = getattr(cli, "_execute")
        directory = self.output / ("cli-" + operation)
        directory.mkdir(mode=0o700)

        def execute(binary: Path, frame: bytes, timeout: float, flag: str = "--broker-maintenance") -> bytes:
            if str(binary) != self.value["worker"]["path"] or flag != "--broker-maintenance":
                raise ValueError("RegisteredMaintenanceWorkerRequired")
            private_bytes(directory / "request.json", frame, 65536)
            role = f"protocol-{self.serial}"
            self.serial += 1
            child = None
            terminal: dict[str, Any] = {"role": role, "operation": operation, "argv": [str(binary), flag]}
            try:
                with (directory / "stdout").open("xb") as stdout, (directory / "stderr").open("xb") as stderr:
                    child = self.original_spawn([str(binary), flag], stdin=subprocess.PIPE, stdout=stdout, stderr=stderr)
                    terminal["pid"] = child.pid
                    terminal["identity"] = self.resources.register(role, child, self.value["worker"])
                    # Tiny correctness-only CLI operation: closing exemption is
                    # bounded by the registered five-second gap, not a peak claim.
                    self.resources.begin_terminal(role, child)
                    child.communicate(frame, timeout=min(timeout, 4))
                    self.resources.terminal(role, child)
                    terminal["returncode"] = child.returncode
                if child.returncode != 0 or (directory / "stdout").stat().st_size > 65536 or (directory / "stderr").stat().st_size > 65536:
                    raise ValueError("OriginalMaintenanceFailure")
                return (directory / "stdout").read_bytes()
            finally:
                if child is not None and child.returncode is None:
                    stop_original_child(child)
                    terminal["cleanup_returncode"] = child.returncode
                private_bytes(directory / "terminal.json", encoded(terminal), 65536)

        setattr(cli, "_execute", execute)
        rendered = io.StringIO()
        try:
            with contextlib.redirect_stdout(rendered):
                status = cli.main([operation, "--domain", self.value["domain"], "--mode", self.value["mode"],
                    "--source", str(path_for(self.value, source)), "--destination", str(path_for(self.value, destination)),
                    "--timeout", "4", "--max-database-bytes", str(self.value["storage_bounds"]["max_database_bytes"]),
                    "--max-checkpoint-bytes", str(self.value["storage_bounds"]["max_checkpoint_bytes"]),
                    "--max-journal-records", "3"])
            private_bytes(directory / "cli-report.json", rendered.getvalue().encode(), 65536)
            if status != 0:
                raise ValueError("InstalledMaintenanceCliRefused")
        finally:
            setattr(cli, "_execute", original_execute)


def main() -> int:
    if len(sys.argv) != 3:
        raise ValueError("RegisteredDevelopmentConfigRequired")
    config_path, digest = Path(sys.argv[1]), sys.argv[2]
    value = config(config_path, digest)
    sys.path.insert(0, value["sdk"])
    sdk = importlib.import_module("cigar_sdk")
    if type(sdk.__file__) is not str or Path(sdk.__file__).resolve() != Path(value["sdk"]) / "cigar_sdk/__init__.py":
        raise ValueError("InstalledSdkOriginMismatch")
    actor = Actor(value, config_path, digest)
    original_factory = sdk.LocalContextBroker
    class Factory:
        @staticmethod
        def create(domain: str, **options: Any) -> Any:
            before = len(actor.handles)
            directory = actor.output / f"owner-start-{before}"
            directory.mkdir(mode=0o700)
            startup: dict[str, Any] = {"status": "pending", "index": before,
                "declared_constructor": {"domain": domain, "options": options},
                "declared_constructor_is_raw_stdin": False, "raw_initial_replies": 0}
            actor.result.setdefault("owner_starts", []).append(startup)
            private_bytes(directory / "declared-constructor.json", encoded(startup["declared_constructor"]), 65536)

            def initialize(instance: Any, initial_domain: str, **initial_options: Any) -> None:
                instance._workflow_initializing = True
                try:
                    original_factory.__init__(instance, initial_domain, **initial_options)
                finally:
                    instance._workflow_initializing = False

            def load_reply(instance: Any, body: bytes) -> Any:
                if instance._workflow_initializing:
                    index = startup["raw_initial_replies"]
                    if type(index) is not int or index != 0:
                        raise ValueError("ExactlyOneInitialNativeReplyRequired")
                    private_bytes(directory / "initial-native-reply.raw", body, 4 * 1024**2)
                    startup["raw_initial_replies"] = index + 1
                return original_factory._load_reply(instance, body)

            def close_initial(instance: Any) -> None:
                if not instance._workflow_initializing:
                    original_factory.close(instance)
                    return
                handle = getattr(instance, "_process", None)
                if handle is None and len(actor.handles) > before:
                    handle = actor.handles[before]
                role = ("native-initial", "native-maintenance", "native-final")[before] if before < 3 else None
                if handle is None:
                    startup["original_handle_absent"] = True
                    return
                startup.update(pid=handle.pid, role=role)
                registered = role in actor.resources.identities
                if registered and role is not None:
                    startup["identity"] = actor.resources.identities[role]
                    try:
                        actor.resources.begin_terminal(role, handle)
                    except BaseException as error:
                        startup["closing_error_class"] = type(error).__name__
                # Observer failures never prevent the SDK's original abortive cleanup.
                try:
                    original_factory.close(instance)
                except BaseException as error:
                    startup["sdk_cleanup_error_class"] = type(error).__name__
                startup["returncode"] = handle.returncode
                startup["sdk_cleanup_complete"] = getattr(instance, "cleanup_complete", False)
                if registered and role is not None and role in actor.resources.identities:
                    try:
                        actor.resources.terminal(role, handle)
                        startup["terminal_acknowledged"] = True
                    except BaseException as error:
                        startup["terminal_error_class"] = type(error).__name__

            observed_factory = type("InitialObservedBroker", (original_factory,), {
                "__init__": initialize, "_load_reply": load_reply, "close": close_initial})
            try:
                created = observed_factory(domain, **options)
                startup["status"] = "initialized"
                if len(actor.handles) == before + 1:
                    handle = actor.handles[before]
                    role = ("native-initial", "native-maintenance", "native-final")[before]
                    startup.update(pid=handle.pid, role=role, identity=actor.resources.identities[role])
            except BaseException as error:
                startup.update(status="constructor-failed", error_class=type(error).__name__,
                    error_code=getattr(error, "code", None), dispatched=getattr(error, "dispatched", None))
                diagnostic = traceback.format_exc().encode("utf8")
                startup["traceback_truncated"] = len(diagnostic) > 65536
                try:
                    private_bytes(directory / "constructor-traceback.log", diagnostic[:65536], 65536)
                    private_bytes(directory / "result.json", encoded(startup), 65536)
                except BaseException as secondary:
                    startup["record_error_class"] = type(secondary).__name__
                raise
            private_bytes(directory / "result.json", encoded(startup), 65536)
            if len(actor.handles) != before + 1:
                created.close()
                raise ValueError("ExactlyOneOriginalOwnerRequired")
            return actor.wrap(created)
    class DevelopmentStatelessClient:
        """Forget a harness reference; the SDK owns no persistent client socket."""
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.client: Any = sdk.LocalContextClient(*args, **kwargs)

        def __getattr__(self, name: str) -> Any:
            if self.client is None:
                raise sdk.LocalBrokerError("Closed", dispatched=False)
            return getattr(self.client, name)

        def close(self) -> None:
            self.client = None
            actor.result.setdefault("stateless_client_forgets", []).append({
                "scope": "local-reference-only", "os_cleanup_claimed": False})

    adapted = SimpleNamespace(LocalContextBroker=Factory, LocalContextClient=DevelopmentStatelessClient,
        LocalBrokerConnection=sdk.LocalBrokerConnection, LocalBrokerError=sdk.LocalBrokerError)
    owner = None
    try:
        setattr(subprocess, "Popen", actor.spawn_owner)
        options = {"storage_mode": value["mode"], "storage": {"directory": str(path_for(value, "source")),
            "create_directory": True, **value["storage_bounds"]}, "graph": value["graph"], "retention": value["retention"]}
        owner = Factory.create(value["domain"], **options)
        seed(owner, value["recipe"], value["domain"])
        actor(owner, "seeded", 0, None)
        for index in range(14):
            planned = mutation(value["recipe"], value["domain"], index)
            if index == 13:
                revision = owner.source_revision("small")
                identity = owner.prepare_source_delta("small", revision, planned["upserts"], [], planned["provenance"])
                owner.patch_source_checked(identity, "small", revision, planned["upserts"], [], planned["provenance"])
                receipt = owner.source_delta_receipt(identity)
                if receipt["status"] != "admitted":
                    raise ValueError("CheckedReceiptRequired")
                actor.result["checked_receipt"] = {"identity": identity, "receipt": receipt}
                actor.result["updates"].append({"index": index, "outcome": "ok", "checked": True})
            else:
                mutate(owner, actor.admitted["config"]["variant"], planned, actor.result)
            actor(owner, f"ack-{index + 1:02d}", index + 1, None)
        witness: dict[str, Any] = {"status": "pending"}
        actor.result["maintenance"] = witness
        document = next(doc for doc in expected_state(value["recipe"], value["domain"], 14)["state"]["documents"] if doc["id"] == "doc-00019")
        pending = Authority(owner, adapted, document, "small", mutation(value["recipe"], value["domain"], 13)["provenance"], "compact")
        actor.seal_role = "native-initial"
        handoff = python_maintenance(owner, adapted, value["domain"], options, value["recipe"], actor, witness)
        owner = handoff.owner
        actor.result["compact_authority"] = pending.check(owner)
        if owner.source_delta_receipt(identity) != receipt:
            raise ValueError("CompactionCheckedReceiptChanged")
        for index in range(14, 38):
            planned = mutation(value["recipe"], value["domain"], index)
            if index == 37:
                final_revision = owner.source_revision("small")
                final_identity = owner.prepare_source_delta("small", final_revision, planned["upserts"], [], planned["provenance"])
                owner.patch_source_checked(final_identity, "small", final_revision, planned["upserts"], [], planned["provenance"])
                final_receipt = owner.source_delta_receipt(final_identity)
                if final_receipt["status"] != "admitted" or owner.source_delta_receipt(identity)["status"] != "unknown":
                    raise ValueError("RegisteredReceiptRetentionRequired")
                actor.result["final_checked_receipt"] = {"identity": final_identity, "receipt": final_receipt,
                    "older_receipt_status": "unknown"}
                actor.result["updates"].append({"index": index, "outcome": "ok", "checked": True})
            else:
                mutate(owner, actor.admitted["config"]["variant"], planned, actor.result)
            actor(owner, f"ack-{index + 1:02d}", index + 1, None)
        pending = Authority(owner, adapted, document, "small", mutation(value["recipe"], value["domain"], 37)["provenance"], "restore")
        actor.seal_role = "native-maintenance"
        owner.close()
        owner = None
        actor.result["snapshots"].append(actor.protocol("capture", {"store": "output", "label": "final-closed", "applied": 38, "sequence": 45}))
        actor.maintenance("backup", "output", "backup")
        actor.maintenance("restore", "backup", "restored")
        before_restore = actor.protocol("capture", {"store": "restored", "label": "restored-before-activation", "applied": 38, "sequence": 45})
        actor.result["snapshots"].append(before_restore)
        actor.result["restore_activation_check"] = actor.protocol("restore-activation", {"identity": before_restore["source_before"]["database"]})
        options["storage"].update(directory=str(path_for(value, "restored")), create_directory=False)
        owner = Factory.create(value["domain"], **options)
        actor.result["restore_authority"] = pending.check(owner)
        if owner.source_delta_receipt(final_identity) != final_receipt or owner.source_delta_receipt(identity)["status"] != "unknown":
            raise ValueError("RestoreCheckedReceiptChanged")
        actor.result["snapshots"].append(actor.protocol("capture", {"store": "restored", "label": "restored-after-resume", "applied": 38, "sequence": 46}))
        actor.seal_role = "native-final"
        owner.close()
        owner = None
        actor.result["status"] = "verified-development-workflow"
    except Exception as error:
        actor.result.update(status="error", error_class=type(error).__name__, error_code=getattr(error, "code", None))
        actor.result["error_message"] = str(error)[:4096]
        diagnostic = traceback.format_exc().encode("utf8")
        actor.result["primary_traceback_truncated"] = len(diagnostic) > 65536
        try:
            private_bytes(actor.output / "primary-failure-traceback.log", diagnostic[:65536], 65536)
        except Exception as secondary:
            actor.result["primary_traceback_record_error_class"] = type(secondary).__name__
    finally:
        setattr(subprocess, "Popen", actor.original_spawn)
        if owner is not None:
            try:
                actor.seal_role = None
                owner.close()
            except Exception as error:
                actor.result["cleanup_error_class"] = type(error).__name__
                actor.result["status"] = "error"
        actor.result["resources"] = actor.resources.close()
        try:
            config(config_path, digest)
        except Exception as error:
            actor.result.update(status="error", final_input_error_class=type(error).__name__)
        private_bytes(actor.output / "actor-result.json", encoded(actor.result), 4 * 1024**2)
    print(encoded(actor.result).decode(), end="")
    return 0 if actor.result["status"] == "verified-development-workflow" else 1


if __name__ == "__main__":
    raise SystemExit(main())
