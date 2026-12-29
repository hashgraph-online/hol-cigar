"""Installed SDK graph actor with explicit historical backup and default spawn witnesses."""
from __future__ import annotations

import argparse
from collections.abc import Mapping
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
from typing import Any, Iterator, cast

import cigar_sdk
from cigar_sdk import LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.context_types import LocalContextRequest
from cigar_sdk.local_runtime import bundled_worker


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def birth(pid: int) -> str | None:
    value = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "lstart="], capture_output=True, check=False)
    assert value.returncode in (0, 1) and not value.stderr
    return hashlib.sha256(value.stdout.strip()).hexdigest() if value.returncode == 0 else None


def await_gone(family: list[dict[str, Any]]) -> None:
    deadline = time.monotonic() + 5
    while any(birth(value["pid"]) == value["birth"] for value in family):
        assert time.monotonic() < deadline, "snapshot refused: original family still live"
        time.sleep(0.02)


def seal(source: Path, destination: Path) -> None:
    destination.mkdir(mode=0o700)
    for name in ("broker.sqlite3", "broker.sqlite3-journal"):
        path = source / name
        if path.exists():
            assert path.is_file() and not path.is_symlink()
            shutil.copyfile(path, destination / name)
            (destination / name).chmod(0o600)


def close_observed(broker: LocalContextBroker, output: Path, observer: str, snapshot: str, directory: Path) -> None:
    broker.close()
    start = json.loads((output / observer / "family-start.json").read_text())
    family = [{"pid": start[prefix + "_pid"], "birth": start[prefix + "_birth"][1]} for prefix in ("proxy", "child")]
    await_gone(family)
    (output / (observer + "-terminal.json")).write_text(json.dumps({"family": family, "gone": True, "before_snapshot_monotonic_ns": time.monotonic_ns()}))
    seal(directory, output / snapshot)


@contextmanager
def default_launch(worker: Path, output: Path, label: str) -> Iterator[list[dict[str, Any]]]:
    original = subprocess.Popen
    records: list[dict[str, Any]] = []
    children: list[Any] = []
    primary_failure: BaseException | None = None
    def observe(arguments: Any, *args: Any, **kwargs: Any) -> Any:
        # Forward the same arguments/options without adding a worker override.
        child = original(arguments, *args, **kwargs)
        if arguments == [str(worker), "--broker"]:
            children.append(child)
            record: dict[str, Any] = {"pid": child.pid, "parent": os.getpid(), "arguments": list(arguments),
                                     "options_forwarded_unmodified": True}
            records.append(record)
            try:
                record["worker_sha256"] = digest(worker)
                record["birth"] = birth(child.pid)
                observed = subprocess.run(["/bin/ps", "-p", str(child.pid), "-o", "command="], capture_output=True, check=True)
                record["command"] = observed.stdout.decode().strip()
                assert record["birth"] is not None and record["command"] == str(worker) + " --broker"
            except BaseException as error:
                record["observer_failure"] = type(error).__name__ + ":" + str(error)
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
                raise
        return child
    setattr(subprocess, "Popen", observe)
    try:
        yield records
    except BaseException as error:
        primary_failure = error
        raise
    finally:
        setattr(subprocess, "Popen", original)
        terminal: dict[str, Any] = {"family": records, "gone": False}
        try:
            for child in children:
                if primary_failure is not None and child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
            assert len(records) == 1 and len(children) == 1, "one default worker launch required"
            records[0]["exit_code"] = children[0].wait(timeout=5)
            assert all(type(value.get("birth")) is str for value in records), "birth observation failed"
            await_gone(records)
            terminal.update(gone=True, before_snapshot_monotonic_ns=time.monotonic_ns())
        except BaseException as error:
            terminal["finalization_error"] = type(error).__name__ + ":" + str(error)
            if primary_failure is None:
                raise
        finally:
            (output / (label + "-terminal.json")).write_text(json.dumps(terminal))


def context_blocks(context: Mapping[str, Any], documents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    values = cast(list[dict[str, Any]], context["context"]["snapshot"]["blocks"])
    expected = {document["id"]: document for document in documents}
    assert len(values) == len(expected)
    seen = set()
    for value in values:
        citations = value["citations"]
        assert len(citations) == 1
        citation = citations[0]
        document = expected[citation["node_id"]]
        assert citation["node_id"] not in seen
        seen.add(citation["node_id"])
        assert value["text"] == document["text"] and citation["source"] == document["source"]
        assert citation["start_line"] == document["start_line"]
        assert citation["end_line"] == document["start_line"] + len(document["text"].splitlines()) - 1
    assert seen == set(expected)
    return values


def cli(config: dict[str, Any], operation: str, source: Path, destination: Path | None = None) -> dict[str, Any]:
    argv = [sys.executable, "-I", "-B", "-m", "cigar_sdk.store_cli", operation, "--domain", config["domain"],
            "--source", str(source), "--mode", config["mode"], "--timeout", "10", "--max-journal-records", "3"]
    if destination is not None:
        argv.extend(["--destination", str(destination)])
    run = subprocess.run(argv, capture_output=True, timeout=15, check=False)
    assert len(run.stdout) <= 65536 and len(run.stderr) <= 65536
    output = Path(config["output"])
    label = "cli-" + operation + "-" + source.name
    (output / (label + ".stdout.log")).write_bytes(run.stdout)
    (output / (label + ".stderr.log")).write_bytes(run.stderr)
    value = json.loads(run.stdout)
    assert run.returncode == 0 and value["status"] == "verified" and value["worker_stopped"] is True and value["activated"] is False
    assert value["result"]["verified"] is True
    return {"argv": argv, "exit_code": run.returncode, "reply": value}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    config = json.loads(parser.parse_args().config.read_text())
    assert config["schema"] == "cigar.after-fault-actor.v1" and config["runtime"] == "python"
    assert config["recovery_fixture"] in ("natural", "corrupt-copy")
    assert cigar_sdk.__file__ is not None
    package = Path(cigar_sdk.__file__).resolve().parent
    assert str(package) == config["package_root"]
    worker = bundled_worker()
    assert digest(worker) == config["recovery_worker_sha256"]
    output = Path(config["output"])
    directory = output / "store"
    prior_docs, current_docs, notes = config["prior_documents"], config["current_documents"], config["notes_documents"]
    prior_prov, current_prov, notes_prov = config["prior_provenance"], config["current_provenance"], config["notes_provenance"]
    storage = {"directory": str(directory), "create_directory": True, "max_journal_records": 3}
    result: dict[str, Any] = {"schema": "cigar.after-fault-actor-result.v1", "runtime": "python", "actor_pid": os.getpid(),
        "profile": config["profile"], "mode": config["mode"], "package_root": str(package), "recovery_worker": str(worker),
        "initial_mutation_attempts": 0, "stale_negative_attempts": 0, "automatic_mutation_retries": 0,
        "release_qualified": False, "physical_power_loss": False, "maintenance": []}
    baseline = LocalContextBroker(config["domain"], worker_path=config["baseline_helper"], timeout=5, storage_mode=config["mode"], storage=cast(Any, storage))
    try:
        baseline.replace_source("docs", baseline.source_revision("docs"), prior_docs, prior_prov)
        baseline.replace_source("notes", baseline.source_revision("notes"), notes, notes_prov)
        for edge in config["seed_edges"]:
            expected = {source: baseline.source_revision(source) for source in edge["sources"]}
            baseline.set_edge(edge["from"], edge["to"], edge["kind"], True, expected)
        assert baseline.source_revision("docs")["version"] == "4" and baseline.source_revision("notes")["version"] == "2"
    finally:
        close_observed(baseline, output, "observer-baseline", "baseline-closed", directory)
    result["maintenance"].append(cli(config, "verify", directory))
    backup = output / "baseline-backup"
    result["maintenance"].append(cli(config, "backup", directory, backup))
    result["maintenance"].append(cli(config, "verify", backup))
    assert len({item["reply"]["result"]["evidence_sha256"] for item in result["maintenance"]}) == 1
    storage.pop("create_directory")
    broker = LocalContextBroker(config["domain"], worker_path=config["observed_helper"], timeout=5, storage_mode=config["mode"], storage=cast(Any, storage))
    try:
        old = broker.source_revision("docs")
        note_revision = broker.source_revision("notes")
        assert old["version"] == "4" and note_revision["version"] == "2"
        connection = broker.grant({"id": "old-agent", "allowed_sources": ["docs", "notes"], "policy_revision": "fixture"})
        client = LocalContextClient(connection, timeout=5)
        before_request: LocalContextRequest = {"query": "evidence", "required": [document["id"] for document in prior_docs + notes]}
        before = client.compile(before_request)
        context_blocks(before, prior_docs + notes)
        identity = broker.prepare_source_delta("docs", old, config["upserts"], config["removals"], current_prov, nonce=config["nonce"])
        result["initial_mutation_attempts"] += 1
        try:
            ack = broker.patch_source_checked(identity, "docs", old, config["upserts"], config["removals"], current_prov)
        except LocalBrokerError as error:
            result["initial_outcome"] = {"status": "error", "code": error.code, "dispatched": error.dispatched}
            assert config["profile"] != "control" and error.dispatched is None
        else:
            result["initial_outcome"] = {"status": "ack", "receipt": ack}
            assert config["profile"] == "control" and ack["revision"]["version"] == "5"
        result.update(identity=identity, old_revision=old, untouched_revision=note_revision)
    finally:
        close_observed(broker, output, "observer", "before-recovery", directory)
    recovered_directory = directory
    if config["recovery_fixture"] == "corrupt-copy":
        assert config["profile"] == "control"
        recovered_directory = output / "recovery-corrupt"
        seal(directory, recovered_directory)
        database = recovered_directory / "broker.sqlite3"
        before_hash = digest(database)
        if config["mode"] == "sqlite-checkpoint.v1":
            table, column = "broker_meta", "checkpoint_digest"
            read_digest = "SELECT checkpoint_digest FROM broker_meta WHERE id=1"
            update_digest = "UPDATE broker_meta SET checkpoint_digest=? WHERE id=1"
        else:
            table, column = "row_meta", "root_digest"
            read_digest = "SELECT root_digest FROM row_meta WHERE id=1"
            update_digest = "UPDATE row_meta SET root_digest=? WHERE id=1"
        database_owner = sqlite3.connect(database)
        try:
            old_digest = database_owner.execute(read_digest).fetchone()[0]
            assert type(old_digest) is str and len(old_digest) == 64 and old_digest != config["corruption_digest"]
            changed = database_owner.execute(update_digest, (config["corruption_digest"],))
            assert changed.rowcount == 1
            database_owner.commit()
        finally:
            database_owner.close()
        result["corruption"] = {"before_sha256": before_hash, "after_sha256": digest(database), "old_digest": old_digest,
                                "new_digest": config["corruption_digest"], "table": table, "column": column, "affected_rows": 1, "owner_closed": True}
        seal(recovered_directory, output / "corrupt-pre-open")
    recovered = None
    launches: list[dict[str, Any]] = []
    try:
        with default_launch(worker, output, "recovery") as launches:
            try:
                recovered = LocalContextBroker(config["domain"], timeout=5, storage_mode=config["mode"], storage=cast(Any, {"directory": str(recovered_directory), "max_journal_records": 3}))
            except LocalBrokerError as error:
                assert config["profile"] != "control" or config["recovery_fixture"] == "corrupt-copy", "healthy control default recovery refused"
                result["recovery_outcome"] = {"status": "refused", "code": error.code, "dispatched": error.dispatched}
            else:
                try:
                    assert config["recovery_fixture"] != "corrupt-copy", "registered corrupt store was accepted"
                    verify_recovery(recovered, result, config, old, note_revision, identity, connection, before, prior_docs, current_docs, notes, prior_prov, current_prov, notes_prov)
                finally:
                    recovered.close()
    finally:
        result["recovery_family"] = launches
        terminal = json.loads((output / "recovery-terminal.json").read_text())
        if terminal["gone"] is True:
            seal(recovered_directory, output / ("refused-recovery" if recovered is None else "after-recovery"))
    if recovered is None:
        restored_directory = output / "restored-baseline"
        result["maintenance"].append(cli(config, "restore", backup, restored_directory))
        result["maintenance"].append(cli(config, "verify", restored_directory))
        seal(restored_directory, output / "restored-pre-activation")
        restored_launches: list[dict[str, Any]] = []
        try:
            with default_launch(worker, output, "restoration") as restored_launches:
                with LocalContextBroker(config["domain"], timeout=5, storage_mode=config["mode"], storage=cast(Any, {"directory": str(restored_directory), "max_journal_records": 3})) as restored:
                    verify_recovery(restored, result, config, old, note_revision, identity, connection, before, prior_docs, current_docs, notes, prior_prov, current_prov, notes_prov, restored_baseline=True)
        finally:
            result["restoration_family"] = restored_launches
            terminal = json.loads((output / "restoration-terminal.json").read_text())
            if terminal["gone"] is True:
                seal(restored_directory, output / "after-restore")
    result["cleanup_complete"] = True
    print(json.dumps(result, sort_keys=True, allow_nan=False))


def verify_recovery(recovered: LocalContextBroker, result: dict[str, Any], config: dict[str, Any], old: Any, note_revision: Any,
                    identity: Any, connection: Any, before: Any, prior_docs: Any, current_docs: Any, notes: Any,
                    prior_prov: Any, current_prov: Any, notes_prov: Any, *, restored_baseline: bool = False) -> None:
    revision = recovered.source_revision("docs")
    assert revision["epoch"] != old["epoch"] and revision["version"] in ("4", "5")
    current = revision["version"] == "5"
    if restored_baseline:
        assert not current
    if config["profile"] == "control" and not restored_baseline:
        assert current
    proof = recovered.source_delta_receipt(identity)
    if current:
        assert proof["status"] == "admitted" and proof["receipt"]["identity"] == identity
        assert proof["receipt"]["admitted_revision"] == {**old, "version": "5"}
    else:
        assert proof["status"] == "unknown"
    result["stale_negative_attempts"] += 1
    try:
        recovered.patch_source_checked(identity, "docs", old, config["upserts"], config["removals"], current_prov)
        raise AssertionError("old epoch accepted")
    except LocalBrokerError as error:
        assert error.code == "Conflict"
        cas = {"code": error.code, "dispatched": error.dispatched, "equal_version": old["version"] == revision["version"]}
    assert recovered.source_revision("docs") == revision
    actual_notes = recovered.source_revision("notes")
    assert actual_notes["version"] == note_revision["version"] == "2"
    assert recovered.provenance("notes") == notes_prov
    chosen = current_docs if current else prior_docs
    assert recovered.provenance("docs") == (current_prov if current else prior_prov)
    fresh = LocalContextClient(recovered.grant({"id": "fresh-agent", "allowed_sources": ["docs", "notes"], "policy_revision": "fixture"}), timeout=5)
    try:
        fresh.revalidate(before["ticket"])
        raise AssertionError("old ticket accepted")
    except LocalBrokerError as error:
        assert error.code == "AccessDenied"
        ticket_refusal = {"code": error.code, "dispatched": error.dispatched}
    exported = connection.export()
    exported["port"] = recovered.capabilities()["port"]
    exported["epoch"] = revision["epoch"]
    retired = LocalContextClient(LocalBrokerConnection.from_config(exported), timeout=5)
    try:
        retired.compile({"query": "evidence", "required": ["fact"]})
        raise AssertionError("retired grant accepted")
    except LocalBrokerError as error:
        grant_refusal = {"code": error.code, "dispatched": error.dispatched}
    request: LocalContextRequest = {"query": "evidence", "required": [document["id"] for document in chosen + notes]}
    context = fresh.compile(request)
    actual = context_blocks(context, chosen + notes)
    fresh.revalidate(context["ticket"])
    fresh.forget_ticket(context["ticket"])
    scoped = LocalContextClient(recovered.grant({"id": "notes-only", "allowed_sources": ["notes"], "policy_revision": "fixture"}), timeout=5)
    notes_context = scoped.compile({"query": "evidence", "required": ["ref"]})
    note_blocks = context_blocks(notes_context, [document for document in notes if document["id"] == "ref"])
    scoped.forget_ticket(notes_context["ticket"])
    try:
        scoped.compile({"query": "evidence", "required": ["counter"]})
        raise AssertionError("cross-scope hard contradiction accepted")
    except LocalBrokerError as error:
        assert error.code == "RequiredUnavailable" and error.dispatched is True
        scoped_dependency_refusal = {"code": error.code, "dispatched": error.dispatched}
    assert recovered.source_revision("notes") == actual_notes and recovered.provenance("notes") == notes_prov
    try:
        recovered.patch_source("notes", actual_notes, [{"id": "obsolete", "source": "notes", "text": "Forbidden ownership hijack", "start_line": 1}], [], notes_prov)
        raise AssertionError("reserved obsolete ID hijacked")
    except LocalBrokerError as error:
        assert error.code == "AccessDenied"
        hijack = {"code": error.code, "dispatched": error.dispatched}
    assert recovered.source_revision("notes") == actual_notes
    value = {"status": "exact-current" if current else "exact-prior", "revision": revision, "proof": proof, "blocks": actual,
             "notes_blocks": note_blocks, "notes_revision": actual_notes, "scoped_dependency_refusal": scoped_dependency_refusal, "old_cas_refusal": cas, "old_ticket_refusal": ticket_refusal,
             "old_grant_refusal": grant_refusal, "hijack_refusal": hijack, "following_authorized_call": True}
    result["restoration_outcome" if restored_baseline else "recovery_outcome"] = value


if __name__ == "__main__":
    main()
