"""Private, synthetic-only Python host actor for durable_update_producer.py."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def snapshot_label(phase: str) -> str:
    if type(phase) is not str or phase not in ("steady", "maintenance", "pressure", "restored-closed"):
        raise ValueError("UnknownSnapshotPhase")
    return "storage-pressure" if phase == "pressure" else phase


def main():
    payload = sys.stdin.buffer.readline(4 * 1024 * 1024 + 1)
    if len(payload) > 4 * 1024 * 1024 or not payload.endswith(b"\n"):
        raise ValueError("bounded actor configuration required")
    config = json.loads(payload)
    sys.path.insert(0, config["sdk"])
    import cigar_sdk
    from cigar_sdk import (
        LocalBrokerConnection,
        LocalBrokerError,
        LocalContextBroker,
        LocalContextClient,
    )

    if (
        Path(cigar_sdk.__file__).resolve()
        != (Path(config["sdk"]) / "cigar_sdk/__init__.py").resolve()
    ):
        raise ValueError("unexpected SDK import")
    birth = subprocess.check_output(
        ["/bin/ps", "-p", str(os.getpid()), "-o", "lstart="], text=True
    ).strip()
    if not birth:
        raise ValueError("OS birth identity unavailable")
    raw = {
        "process_identity": f"{os.getpid()}:{hashlib.sha256(birth.encode()).hexdigest()}",
        "updates": [],
        "reads": [],
        "restore": None,
        "snapshots": [],
        "peak_rss_bytes": None,
        "sdk_loaded_from": str(Path(cigar_sdk.__file__).resolve()),
        "phase_actions": "bounded journal pruning/full edge-free state snapshots; pressure unexercised",
    }
    origin = time.perf_counter_ns()

    def now():
        return time.perf_counter_ns() - origin

    candidate = config["variant"] == "candidate"
    options = {
        "worker_path": config["worker"],
        "timeout": 120,
        "graph": {"max_documents": len(config["documents"]) + 1},
        "storage": {
            "directory": config["directory"],
            "create_directory": True,
            "max_journal_records": config["max_journal_records"],
        },
    }
    if candidate:
        options["storage_mode"] = "sqlite-rows.v1"
    domain = "durable-fixture"
    provenance = {
        "authority": "durable-fixture",
        "upstream_revision": "initial",
        "observed_at_ms": 1,
        "valid_until_ms": None,
        "origin": "host",
        "derived_from": [],
    }
    documents = {document["id"]: document for document in config["documents"]}
    broker = None
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)

    def grant(owner, identity):
        return owner.grant(
            {
                "id": identity,
                "allowed_sources": ["corpus", "small"],
                "policy_revision": "fixture",
            },
            limits={"max_proposal_documents": min(256, len(config["documents"]) + 1)},
        )

    def evidence(owner, client):
        observed = []
        ids = sorted(documents)
        for offset in range(0, len(ids), 16):
            batch = ids[offset : offset + 16]
            context = client.compile(
                {
                    "query": "",
                    "required": batch,
                    "allowed": batch,
                    "max_tokens": 16384,
                    "max_blocks": len(batch),
                }
            )
            try:
                selected = set()
                for block in context["context"]["snapshot"]["blocks"]:
                    for citation in block["citations"]:
                        node = citation["node_id"]
                        if (
                            node not in batch
                            or node in selected
                            or block["text"] != documents[node]["text"]
                        ):
                            raise AssertionError(
                                "observed evidence differs from admitted intent"
                            )
                        selected.add(node)
                        observed.append({"text": block["text"], "citation": citation})
                if selected != set(batch):
                    raise AssertionError("missing observed evidence")
            finally:
                client.forget_ticket(context["ticket"])
        return {
            "documents": observed,
            "sources": {
                source: {
                    "revision": owner.source_revision(source),
                    "provenance": owner.provenance(source),
                }
                for source in ("corpus", "small")
            },
        }

    def read(client, phase):
        started = now()
        context = None
        status = "ok"
        try:
            context = client.compile(
                {
                    "query": "",
                    "required": [config["documents"][-1]["id"]],
                    "max_tokens": 512,
                    "max_blocks": 1,
                }
            )
        except LocalBrokerError as error:
            status = (
                "unknown"
                if error.dispatched is not False
                and error.code in ("Transport", "Timeout")
                else "error"
            )
        finished = now()
        if context is not None:
            try:
                client.forget_ticket(context["ticket"])
            except LocalBrokerError:
                status = "error"
        return {
            "phase": phase,
            "status": status,
            "duration_ms": (finished - started) / 1e6,
            "started_ns": started,
            "finished_ns": finished,
        }

    def capture(label):
        snapshot_config = {
            "database": str(Path(config["directory"]) / "broker.sqlite3"),
            "output": str(Path(config["output"]) / ("snapshot-" + label)),
            "label": label,
            "expected": config["phase_expectations"][label],
            "quiescence": {
                "primary_status": "ok",
                "reads_drained": True,
                "proofs_drained": True,
                "next_mutation_blocked": True,
            },
        }
        prefix = Path(config["output"]) / ("snapshot-helper-" + label)
        prefix.with_suffix(".config.json").write_text(
            json.dumps(snapshot_config) + "\n"
        )
        # The helper has no subprocesses. subprocess.run kills/waits its own
        # original child on timeout; it never signals a reaped process group.
        try:
            with (
                prefix.with_suffix(".stdout").open("xb") as stdout,
                prefix.with_suffix(".stderr").open("xb") as stderr,
            ):
                result = subprocess.run(
                    [config["snapshot_python"], "-I", "-B", config["snapshot_helper"]],
                    input=json.dumps(snapshot_config).encode(),
                    stdout=stdout,
                    stderr=stderr,
                    timeout=120,
                    check=False,
                )
        except Exception as error:
            prefix.with_suffix(".failure.json").write_text(
                json.dumps(
                    {"error": type(error).__name__, "primary_mutation_retry": False}
                )
                + "\n"
            )
            raise
        stdout_path, stderr_path = (
            prefix.with_suffix(".stdout"),
            prefix.with_suffix(".stderr"),
        )
        if (
            stdout_path.stat().st_size > 128 * 1024
            or stderr_path.stat().st_size > 128 * 1024
        ):
            raise AssertionError("snapshot output exceeded bound")
        record = json.loads(stdout_path.read_bytes())
        raw["snapshots"].append(record)
        if result.returncode or record["status"] != "verified-development-evidence":
            raise AssertionError("independent snapshot refused")

    try:
        broker = LocalContextBroker(domain, **options)
        broker.replace_source(
            "corpus",
            broker.source_revision("corpus"),
            list(documents.values()),
            provenance,
        )
        connections = [grant(broker, f"reader-{index}") for index in range(4)]
        readers = [
            LocalContextClient(connection, timeout=120) for connection in connections
        ]
        verifier = LocalContextClient(grant(broker, "verifier"), timeout=120)
        for intent in config["intents"]:
            source = intent["source"]
            expected = broker.source_revision(source)
            normalized = {
                "source": source,
                "expected_version": expected["version"],
                "upserts": intent["upserts"],
                "removed": intent["removed"],
                "provenance": intent["provenance"],
            }
            futures = (
                []
                if intent["phase"] == "warmup"
                else [pool.submit(read, client, intent["phase"]) for client in readers]
            )
            started = now()
            status = "ok"
            try:
                if candidate:
                    broker.patch_source(
                        source,
                        expected,
                        intent["upserts"],
                        intent["removed"],
                        intent["provenance"],
                    )
                else:
                    replacement = {
                        key: value
                        for key, value in documents.items()
                        if value["source"] == source
                    }
                    replacement.update(
                        {document["id"]: document for document in intent["upserts"]}
                    )
                    broker.replace_source(
                        source,
                        expected,
                        list(replacement.values()),
                        intent["provenance"],
                    )
            except LocalBrokerError as error:
                status = (
                    "unknown"
                    if error.dispatched is not False
                    and error.code in ("Transport", "Timeout")
                    else "error"
                )
            finished = now()
            raw["reads"].extend(future.result() for future in futures)
            observation = {
                "index": intent["index"],
                "phase": intent["phase"],
                "intent": normalized,
                "status": status,
                "ack_ms": (finished - started) / 1e6,
                "started_ns": started,
                "finished_ns": finished,
                "application_bytes": None,
                "physical_write_bytes": None,
                "logical_byte_method": "unavailable",
                "evidence": None,
                "phase_us": {
                    name: None
                    for name in (
                        "mutation_and_index",
                        "encode_and_hash",
                        "sqlite_statements",
                        "durable_commit",
                        "unattributed",
                    )
                },
            }
            raw["updates"].append(observation)
            if status != "ok":
                raw["error_code"] = "PrimaryMutation" + status.title()
                break
            if any(read["status"] != "ok" for read in raw["reads"]):
                raise AssertionError(
                    "read or ticket cleanup failed; snapshot forbidden"
                )
            documents.update(
                {document["id"]: document for document in intent["upserts"]}
            )
            if candidate:
                diagnostics = broker.storage_diagnostics()
                commit = diagnostics["last_commit"]
                if commit is None:
                    raise AssertionError("missing committed phase observation")
                observation["application_bytes"] = commit["application_bytes"]
                observation["logical_byte_method"] = "native-logical"
                observation["phase_us"] = {
                    "mutation_and_index": diagnostics["mutation_and_index_us"],
                    "encode_and_hash": commit["row_encode_and_hash_us"],
                    "sqlite_statements": commit["sqlite_statements_us"],
                    "durable_commit": commit["durable_commit_us"],
                    "unattributed": commit.get("unattributed_us"),
                }
            observation["evidence"] = evidence(broker, verifier)
            if intent["index"] in (13, 25, 37):
                capture(snapshot_label(intent["phase"]))
        if (
            len(raw["updates"]) == len(config["intents"])
            and raw["updates"][-1]["status"] == "ok"
        ):
            old_context = verifier.compile(
                {
                    "query": "",
                    "required": [config["documents"][-1]["id"]],
                    "max_tokens": 512,
                }
            )
            old_epoch = broker.capabilities()["epoch"]
            old_config = connections[0].export()
            broker.close()
            if not broker.cleanup_complete:
                raise AssertionError("primary owner cleanup incomplete")
            restore_started = now()
            broker = LocalContextBroker(domain, **options)
            restore_finished = now()
            fresh = LocalContextClient(grant(broker, "restored-verifier"), timeout=120)
            restored_evidence = evidence(broker, fresh)
            restored = {
                "status": "ok",
                "duration_ms": (restore_finished - restore_started) / 1e6,
                "evidence": restored_evidence,
                "fresh_authority": broker.capabilities()["epoch"] != old_epoch,
                "old_grant_refused": False,
                "old_ticket_refused": False,
            }
            raw["restore"] = restored
            old_client = LocalContextClient(
                LocalBrokerConnection.from_config(
                    {**old_config, "port": broker.capabilities()["port"]}
                ),
                timeout=5,
            )
            try:
                old_client.compile({"query": "", "max_tokens": 512})
            except LocalBrokerError as error:
                restored["old_grant_refused"] = (
                    error.code == "Transport" and error.dispatched is False
                )
            try:
                fresh.explain(old_context["ticket"])
            except LocalBrokerError as error:
                restored["old_ticket_refused"] = error.code == "AccessDenied"
    except Exception as error:
        raw["error_code"] = "Actor" + (
            error.code if isinstance(error, LocalBrokerError) else type(error).__name__
        )
    finally:
        pool.shutdown(wait=True)
        if broker is not None:
            try:
                broker.close()
                if not broker.cleanup_complete:
                    raw["cleanup_error"] = "OwnerCleanupIncomplete"
                elif raw.get("error_code") is None and raw["restore"] is not None:
                    capture("restored-closed")
            except Exception as error:
                raw["final_snapshot_or_cleanup_error"] = type(error).__name__
    print(json.dumps(raw, separators=(",", ":"), allow_nan=False), flush=True)


if __name__ == "__main__":
    main()
