"""Installed SDK startup/maintenance directory-sync controls with closed evidence."""
from __future__ import annotations

import argparse
import importlib.util
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, cast

import cigar_sdk
from cigar_sdk import LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.local_runtime import bundled_worker


def load_utilities(config: dict[str, Any]) -> Any:
    path = Path(config["utilities"])
    assert not path.is_symlink() and path.is_file()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == config["utilities_sha256"]
    spec = importlib.util.spec_from_file_location("registered_after_utilities", config["utilities"])
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.digest(Path(config["utilities"])) == config["utilities_sha256"]
    return module


def seal(source: Path, target: Path) -> dict[str, Any]:
    target.mkdir(mode=0o700)
    records = []
    for path in sorted(source.iterdir()):
        assert path.name in ("broker.sqlite3", "broker.sqlite3-journal", "manifest.json")
        assert path.is_file() and not path.is_symlink()
        shutil.copyfile(path, target / path.name)
        (target / path.name).chmod(0o600)
        records.append({"name": path.name, "bytes": path.stat().st_size})
    return {"directory_exists": source.is_dir(), "database_exists": (source / "broker.sqlite3").exists(), "files": records}


def cli(config: dict[str, Any], label: str, operation: str, source: Path, destination: Path | None = None,
        worker: str | None = None, expected_failure: bool = False) -> dict[str, Any]:
    argv = [sys.executable, "-I", "-B", "-m", "cigar_sdk.store_cli", operation, "--domain", config["domain"],
            "--source", str(source), "--mode", config["mode"], "--timeout", "10", "--max-journal-records", "3"]
    if destination is not None:
        argv += ["--destination", str(destination)]
    if worker is not None:
        argv += ["--worker", worker]
    process = subprocess.run(argv, capture_output=True, timeout=15, check=False)
    output = Path(config["output"])
    assert len(process.stdout) <= 65536 and len(process.stderr) <= 65536
    (output / (label + ".stdout.log")).write_bytes(process.stdout)
    (output / (label + ".stderr.log")).write_bytes(process.stderr)
    value = json.loads(process.stdout)
    assert value["activated"] is False and value["worker_stopped"] is True
    if expected_failure:
        assert process.returncode == 1 and value["status"] == "error" and value["error_code"] == "Unavailable"
        assert value["output_state"] == "unverified_possible" and value["retry"] == "reconcile_output"
    else:
        assert process.returncode == 0 and value["status"] == "verified" and value["result"]["verified"] is True
    return {"argv": argv, "exit_code": process.returncode, "reply": value}


def terminal(config: dict[str, Any], name: str, utilities: Any) -> dict[str, Any]:
    output = Path(config["output"])
    start = json.loads((output / "observers" / name / "family-start.json").read_text())
    family = [{"pid": start[k + "_pid"], "birth": start[k + "_birth"][1]} for k in ("proxy", "child")]
    utilities.await_gone(family)
    value = {"family": family, "gone": True, "before_snapshot_monotonic_ns": time.monotonic_ns()}
    (output / (name + "-terminal.json")).write_text(json.dumps(value))
    return value


def seed(owner: LocalContextBroker, config: dict[str, Any]) -> None:
    owner.replace_source("docs", owner.source_revision("docs"), config["prior_documents"], config["prior_provenance"])
    owner.replace_source("notes", owner.source_revision("notes"), config["notes_documents"], config["notes_provenance"])
    for edge in config["seed_edges"]:
        owner.set_edge(edge["from"], edge["to"], edge["kind"], True, {s: owner.source_revision(s) for s in edge["sources"]})
    assert owner.source_revision("docs")["version"] == "4"
    owner.patch_source("docs", owner.source_revision("docs"), config["upserts"], config["removals"], config["current_provenance"])
    assert owner.source_revision("docs")["version"] == "5" and owner.source_revision("notes")["version"] == "2"


def healthy(owner: LocalContextBroker, config: dict[str, Any], old: dict[str, Any], old_connection: Any,
            old_ticket: Any, utilities: Any) -> dict[str, Any]:
    docs, notes = owner.source_revision("docs"), owner.source_revision("notes")
    assert docs["version"] == "5" and notes["version"] == "2" and docs["epoch"] != old["epoch"]
    assert owner.provenance("docs") == config["current_provenance"] and owner.provenance("notes") == config["notes_provenance"]
    refusals = {}
    try:
        owner.patch_source("docs", cast(Any, old), [], [], config["current_provenance"])
        raise AssertionError("old epoch accepted")
    except LocalBrokerError as error:
        assert error.code == "Conflict"
        refusals["old_cas"] = {"code": error.code, "dispatched": error.dispatched}
    assert owner.source_revision("docs") == docs
    fresh = LocalContextClient(owner.grant({"id": "fresh", "allowed_sources": ["docs", "notes"], "policy_revision": "fixture"}), timeout=5)
    try:
        fresh.revalidate(old_ticket)
        raise AssertionError("old ticket accepted")
    except LocalBrokerError as error:
        assert error.code == "AccessDenied"
        refusals["old_ticket"] = {"code": error.code, "dispatched": error.dispatched}
    exported = old_connection.export()
    exported.update(port=owner.capabilities()["port"], epoch=docs["epoch"])
    retired = LocalContextClient(LocalBrokerConnection.from_config(exported), timeout=5)
    try:
        retired.compile({"query": "evidence", "required": ["fact"]})
        raise AssertionError("retired secret accepted")
    except LocalBrokerError as error:
        refusals["old_secret"] = {"code": error.code, "dispatched": error.dispatched}
    context = fresh.compile({"query": "evidence", "required": [d["id"] for d in config["current_documents"] + config["notes_documents"]]})
    blocks = utilities.context_blocks(context, config["current_documents"] + config["notes_documents"])
    fresh.revalidate(context["ticket"])
    fresh.forget_ticket(context["ticket"])
    scoped = LocalContextClient(owner.grant({"id": "notes-only", "allowed_sources": ["notes"], "policy_revision": "fixture"}), timeout=5)
    independent = scoped.compile({"query": "evidence", "required": ["ref"]})
    notes_blocks = utilities.context_blocks(independent, [d for d in config["notes_documents"] if d["id"] == "ref"])
    scoped.forget_ticket(independent["ticket"])
    try:
        scoped.compile({"query": "evidence", "required": ["counter"]})
        raise AssertionError("restricted hard dependency accepted")
    except LocalBrokerError as error:
        assert error.code == "RequiredUnavailable" and error.dispatched is True
        refusals["scoped_dependency"] = {"code": error.code, "dispatched": error.dispatched}
    try:
        owner.patch_source("notes", notes, [{"id": "obsolete", "source": "notes", "text": "Forbidden hijack", "start_line": 1}], [], config["notes_provenance"])
        raise AssertionError("withdrawn ID hijacked")
    except LocalBrokerError as error:
        assert error.code == "AccessDenied"
        refusals["withdrawn_id"] = {"code": error.code, "dispatched": error.dispatched}
    assert owner.source_revision("notes") == notes
    return {"docs_revision": docs, "notes_revision": notes, "blocks": blocks, "notes_blocks": notes_blocks, "refusals": refusals,
            "following_authorized_call": True}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    config = json.loads(parser.parse_args().config.read_text())
    assert config["schema"] == "cigar.directory-fault-actor.v1" and config["runtime"] == "python"
    assert cigar_sdk.__file__ is not None and str(Path(cigar_sdk.__file__).resolve().parent) == config["package_root"]
    utilities = load_utilities(config)
    stock = bundled_worker()
    assert utilities.digest(stock) == config["recovery_worker_sha256"]
    output = Path(config["output"])
    baseline = output / "baseline"
    result: dict[str, Any] = {"schema": "cigar.directory-fault-actor-result.v1", "runtime": "python", "profile": config["profile"],
        "mode": config["mode"], "actor_pid": __import__("os").getpid(), "package_root": config["package_root"],
        "stock_worker": str(stock), "operations": [], "maintenance": [], "automatic_retries": 0,
        "release_qualified": False, "physical_power_loss": False}
    old_connection = old_ticket = old = None
    with utilities.default_launch(stock, output, "baseline"):
        with LocalContextBroker(config["domain"], timeout=5, storage_mode=config["mode"],
                storage=cast(Any, {"directory": str(baseline), "create_directory": True, "max_journal_records": 3})) as baseline_owner:
            seed(baseline_owner, config)
            old = dict(baseline_owner.source_revision("docs"))
            old_connection = baseline_owner.grant({"id": "old", "allowed_sources": ["docs", "notes"], "policy_revision": "fixture"})
            client = LocalContextClient(old_connection, timeout=5)
            context = client.compile({"query": "evidence", "required": [d["id"] for d in config["current_documents"] + config["notes_documents"]]})
            utilities.context_blocks(context, config["current_documents"] + config["notes_documents"])
            old_ticket = context["ticket"]
            result["old_revision"] = old
            result["old_notes_revision"] = dict(baseline_owner.source_revision("notes"))
    result["baseline"] = seal(baseline, output / "baseline-closed")
    result["maintenance"].append(cli(config, "baseline-verify", "verify", baseline))
    backup = output / "baseline-backup"
    result["maintenance"].append(cli(config, "baseline-backup", "backup", baseline, backup))
    result["maintenance"].append(cli(config, "baseline-backup-verify", "verify", backup))
    for operation in config["registered_operations"]:
        label, kind = operation["label"], operation["kind"]
        assert kind in ("new-init", "resume", "backup", "restore")
        target = output / label
        expected_failure = config["profile"] != "control"
        pre_open = None
        if kind == "resume":
            seal(baseline, target)
            pre_open = seal(target, output / (label + "-pre-open"))
        if kind in ("new-init", "resume"):
            owner: LocalContextBroker | None = None
            record: dict[str, Any] = {"kind": kind, "label": label, "attempts": 1, "pre_open": pre_open}
            try:
                try:
                    owner = LocalContextBroker(config["domain"], worker_path=operation["proxy"], timeout=5,
                        storage_mode=config["mode"], storage=cast(Any, {"directory": str(target), "create_directory": kind == "new-init", "max_journal_records": 3}))
                except LocalBrokerError as error:
                    assert expected_failure and error.code == "Unavailable" and error.dispatched is False
                    record["outcome"] = {"status": "refused", "code": error.code, "dispatched": error.dispatched}
                else:
                    assert not expected_failure, "modeled startup failure accepted"
                    record["outcome"] = {"status": "ready", "port": owner.capabilities()["port"]}
                    if kind == "new-init":
                        seed(owner, config)
                    record["healthy"] = healthy(owner, config, old, old_connection, old_ticket, utilities)
            finally:
                if owner is not None:
                    owner.close()
                record["family"] = terminal(config, label, utilities)
                record["sealed"] = seal(target, output / (label + "-closed"))
            # Reopen the actual retained target with the default bundled worker.
            # Empty initialization recovery remains empty; it is not reseeded.
            try:
                with utilities.default_launch(stock, output, label + "-target-recovery") as recovered_family:
                    with LocalContextBroker(config["domain"], timeout=5, storage_mode=config["mode"],
                            storage=cast(Any, {"directory": str(target), "create_directory": kind == "new-init", "max_journal_records": 3})) as recovered:
                        if expected_failure and kind == "new-init":
                            docs, notes = recovered.source_revision("docs"), recovered.source_revision("notes")
                            assert docs["version"] == notes["version"] == "0"
                            fresh_client = LocalContextClient(recovered.grant({"id": "empty", "allowed_sources": ["docs"], "policy_revision": "fixture"}), timeout=5)
                            empty_context = fresh_client.compile({"query": "evidence"})
                            assert not empty_context["context"]["snapshot"]["blocks"]
                            fresh_client.forget_ticket(empty_context["ticket"])
                            record["target_recovery"] = {"projection": "empty", "docs_revision": docs, "notes_revision": notes,
                                                         "blocks": [], "following_authorized_call": True}
                        else:
                            record["target_recovery"] = {"projection": "full", **healthy(recovered, config, old, old_connection, old_ticket, utilities)}
            finally:
                done = json.loads((output / (label + "-target-recovery-terminal.json")).read_text())
                if done["gone"] is True:
                    record["target_after_recovery"] = seal(target, output / (label + "-target-after-recovery"))
            record["target_recovery_family"] = recovered_family
        else:
            record = {"kind": kind, "label": label, "attempts": 1}
            try:
                record["cli"] = cli(config, label, kind, baseline if kind == "backup" else backup, target,
                                    worker=operation["proxy"], expected_failure=expected_failure)
            finally:
                record["family"] = terminal(config, label, utilities)
                if target.exists():
                    record["sealed"] = seal(target, output / (label + "-closed"))
            # Explicit reconciliation is a read-only default verification, not retry.
            record["output_verification"] = cli(config, label + "-output-verify", "verify", target)
        # Every target is followed by a distinct default verified historical restore.
        # Failed target paths and outputs remain retained and are never overwritten.
        restored = output / (label + "-operator-restored")
        result["maintenance"].append(cli(config, label + "-restore", "restore", backup, restored))
        result["maintenance"].append(cli(config, label + "-restored-verify", "verify", restored))
        record["restored_pre_activation"] = seal(restored, output / (label + "-restored-pre-activation"))
        try:
            with utilities.default_launch(stock, output, label + "-activation") as family:
                with LocalContextBroker(config["domain"], timeout=5, storage_mode=config["mode"],
                        storage=cast(Any, {"directory": str(restored), "max_journal_records": 3})) as fresh:
                    record["activation"] = healthy(fresh, config, old, old_connection, old_ticket, utilities)
        finally:
            done = json.loads((output / (label + "-activation-terminal.json")).read_text())
            if done["gone"] is True:
                record["restored_after_activation"] = seal(restored, output / (label + "-restored-after-activation"))
        record["activation_family"] = family
        result["operations"].append(record)
    result["baseline_unchanged"] = utilities.digest(baseline / "broker.sqlite3") == utilities.digest(output / "baseline-closed/broker.sqlite3")
    assert result["baseline_unchanged"]
    result["cleanup_complete"] = True
    print(json.dumps(result, sort_keys=True, allow_nan=False))

if __name__ == "__main__":
    main()
