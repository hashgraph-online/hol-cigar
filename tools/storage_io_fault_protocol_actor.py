"""Installed public SDK actor; one initial checked dispatch, explicit stale-CAS control."""
from __future__ import annotations

import argparse
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from typing import Any, cast

import cigar_sdk
from cigar_sdk import LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.context_types import LocalContextRequest
from cigar_sdk.local_runtime import bundled_worker


def birth(pid: int) -> str | None:
    value = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "lstart="], capture_output=True, check=False)
    assert value.returncode in (0, 1) and not value.stderr
    return hashlib.sha256(value.stdout.strip()).hexdigest() if value.returncode == 0 else None


def recovered_family(worker: Path) -> list[dict[str, Any]]:
    children = subprocess.run(["/usr/bin/pgrep", "-P", str(os.getpid())], capture_output=True, check=False)
    assert children.returncode in (0, 1) and not children.stderr
    found = []
    for raw in children.stdout.split():
        pid = int(raw)
        command = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "command="], capture_output=True, check=True).stdout.decode().strip()
        if command == str(worker) + " --broker":
            found.append({"pid": pid, "birth": birth(pid), "parent": os.getpid(), "command": command})
    assert len(found) == 1 and found[0]["birth"] is not None
    return found


def await_gone(family: list[dict[str, Any]]) -> None:
    deadline = time.monotonic() + 5
    while any(birth(value["pid"]) == value["birth"] for value in family):
        assert time.monotonic() < deadline, "owned worker family still live; snapshot refused"
        time.sleep(0.02)


def seal(directory: Path, output: Path) -> None:
    output.mkdir(mode=0o700)
    for name in ("broker.sqlite3", "broker.sqlite3-journal"):
        source = directory / name
        if source.exists():
            assert not source.is_symlink() and source.is_file()
            shutil.copyfile(source, output / name)
            (output / name).chmod(0o600)


def blocks(context: Mapping[str, Any], document: dict[str, Any]) -> list[dict[str, Any]]:
    value = cast(list[dict[str, Any]], context["context"]["snapshot"]["blocks"])
    assert len(value) == 1 and value[0]["text"] == document["text"]
    citations = value[0]["citations"]
    assert len(citations) == 1
    assert citations[0]["node_id"] == document["id"] and citations[0]["source"] == "docs"
    assert citations[0]["start_line"] == 27 and citations[0]["end_line"] == 28
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    assert config["schema"] == "cigar.protocol-fault-actor.v1"
    assert cigar_sdk.__file__ is not None
    package = Path(cigar_sdk.__file__).resolve().parent
    assert str(package) == config["package_root"]
    recovery_worker = bundled_worker()
    assert hashlib.sha256(recovery_worker.read_bytes()).hexdigest() == config["recovery_worker_sha256"]
    output = Path(config["output"])
    directory = output / "store"
    initial, updated, provenance = config["initial"], config["updated"], config["provenance"]
    request: LocalContextRequest = {"query": "evidence", "required": [initial["id"]]}
    storage = {"directory": str(directory), "create_directory": True, "max_journal_records": 3}
    result: dict[str, Any] = {"schema": "cigar.protocol-fault-actor-result.v1", "runtime": "python",
        "profile": config["profile"], "mode": config["mode"], "package_root": str(package), "actor_pid": os.getpid(),
        "initial_mutation_attempts": 0, "stale_negative_attempts": 0, "automatic_mutation_retries": 0,
        "release_qualified": False, "physical_power_loss": False}
    broker = LocalContextBroker(config["domain"], worker_path=config["observed_helper"], timeout=5,
                               storage_mode=config["mode"], storage=cast(Any, storage))
    try:
        broker.replace_source("docs", broker.source_revision("docs"), [initial], provenance)
        old = broker.source_revision("docs")
        assert old["version"] == "1"
        connection = broker.grant({"id": "old-agent", "allowed_sources": ["docs"], "policy_revision": "fixture"})
        client = LocalContextClient(connection, timeout=5)
        before = client.compile(request)
        old_blocks = blocks(before, initial)
        identity = broker.prepare_source_delta("docs", old, [updated], [], provenance, nonce=config["nonce"])
        assert identity["nonce"] == config["nonce"]
        result["initial_mutation_attempts"] += 1
        try:
            ack = broker.patch_source_checked(identity, "docs", old, [updated], [], provenance)
        except LocalBrokerError as error:
            result["initial_outcome"] = {"status": "error", "code": error.code, "dispatched": error.dispatched}
            assert config["profile"] != "control" and error.dispatched is None
        else:
            result["initial_outcome"] = {"status": "ack", "receipt": ack}
            assert config["profile"] == "control" and ack["revision"]["version"] == "2"
        result.update(identity=identity, old_revision=old)
    finally:
        broker.close()
        witness = json.loads((output / "observer/family-start.json").read_text())
        initial_family = [{"pid": witness[prefix + "_pid"], "birth": witness[prefix + "_birth"][1]}
                          for prefix in ("proxy", "child")]
        await_gone(initial_family)
        (output / "initial-family-terminal.json").write_text(json.dumps({"family": initial_family, "gone": True, "before_snapshot_monotonic_ns": time.monotonic_ns()}))
        seal(directory, output / "before-recovery")
    assert broker.cleanup_complete
    storage = {"directory": str(directory), "max_journal_records": 3}
    recovery_family: list[dict[str, Any]] = []
    try:
        with LocalContextBroker(config["domain"], timeout=5, storage_mode=config["mode"], storage=cast(Any, storage)) as recovered:
            recovery_family = recovered_family(recovery_worker)
            result["recovery_family"] = recovery_family
            revision = recovered.source_revision("docs")
            assert revision["epoch"] != old["epoch"]
            committed = config["profile"] in ("control", "post-commit-pre-emit-drop")
            assert revision["version"] == ("2" if committed else "1")
            proof = recovered.source_delta_receipt(identity)
            if committed:
                assert proof["status"] == "admitted" and proof["receipt"]["identity"] == identity
                assert proof["receipt"]["admitted_revision"] == {**old, "version": "2"}
            else:
                assert proof["status"] == "unknown"
            result["stale_negative_attempts"] += 1
            try:
                recovered.patch_source_checked(identity, "docs", old, [updated], [], provenance)
                raise AssertionError("old epoch checked intent accepted")
            except LocalBrokerError as error:
                assert error.code == "Conflict"
                result["old_cas_refusal"] = {"code": error.code, "dispatched": error.dispatched,
                                             "equal_version": old["version"] == revision["version"]}
            assert recovered.source_revision("docs") == revision
            assert recovered.provenance("docs") == provenance
            fresh = LocalContextClient(recovered.grant({"id": "new-agent", "allowed_sources": ["docs"], "policy_revision": "fixture"}), timeout=5)
            try:
                fresh.revalidate(before["ticket"])
                raise AssertionError("old ticket accepted")
            except LocalBrokerError as error:
                assert error.code == "AccessDenied"
                result["old_ticket_refusal"] = {"code": error.code, "dispatched": error.dispatched}
            exported = connection.export()
            exported["port"] = recovered.capabilities()["port"]
            exported["epoch"] = revision["epoch"]
            retired = LocalContextClient(LocalBrokerConnection.from_config(exported), timeout=5)
            try:
                retired.compile(request)
                raise AssertionError("old grant accepted")
            except LocalBrokerError as error:
                result["old_grant_refusal"] = {"code": error.code, "dispatched": error.dispatched}
            context = fresh.compile(request)
            actual_blocks = blocks(context, updated if committed else initial)
            if not committed:
                assert actual_blocks == old_blocks
            fresh.revalidate(context["ticket"])
            fresh.forget_ticket(context["ticket"])
            result.update(revision=revision, proof=proof, blocks=actual_blocks, provenance=provenance,
                          recovery_worker=str(recovery_worker), following_authorized_call=True)
    finally:
        assert recovered.cleanup_complete
        assert recovery_family
        await_gone(recovery_family)
        (output / "recovery-family-terminal.json").write_text(json.dumps({"family": recovery_family, "gone": True, "before_snapshot_monotonic_ns": time.monotonic_ns()}))
        seal(directory, output / "after-recovery")
    result["cleanup_complete"] = True
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
