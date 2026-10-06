"""Private installed-SDK actor; each ACK drains before a separate raw copy."""

import json
from pathlib import Path
import subprocess
import sys
import time


def main():
    body = sys.stdin.buffer.readline(512 * 1024 + 1)
    if len(body) > 512 * 1024 or not body.endswith(b"\n"):
        raise ValueError("TraceConfigurationBound")
    config = json.loads(body)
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
        != Path(config["sdk"], "cigar_sdk/__init__.py").resolve()
    ):
        raise ValueError("UnexpectedInstalledSdkOrigin")
    raw = {
        "status": "error",
        "sdk_loaded_from": cigar_sdk.__file__,
        "setup": [],
        "updates": [],
        "snapshots": [],
        "restore": None,
        "owner_closed": False,
        "error_class": None,
        "primary_mutation_retry": False,
    }
    fixture = config["fixture"]
    options = {
        "worker_path": config["worker"],
        "timeout": 30,
        "graph": {"max_documents": 8},
        "storage": {
            "directory": config["directory"],
            "create_directory": True,
            "max_journal_records": 3,
        },
    }
    if config["variant"] == "candidate":
        options["storage_mode"] = "sqlite-rows.v1"
    broker = None
    stage = "initialize"

    def provenance(upstream):
        return {
            "authority": fixture["domain"],
            "upstream_revision": upstream,
            "observed_at_ms": 1,
            "valid_until_ms": None,
            "origin": "host",
            "derived_from": [],
        }

    def capture(label):
        request = {
            "database": str(Path(config["directory"]) / "broker.sqlite3"),
            "output": str(Path(config["output"]) / ("snapshot-" + label)),
            "label": label,
            "expected": config["expectations"][label],
            "quiescence": {
                "primary_status": "ok",
                "reads_drained": True,
                "proofs_drained": True,
                "next_mutation_blocked": True,
            },
        }
        prefix = Path(config["output"]) / ("snapshot-helper-" + label)
        with prefix.with_suffix(".config.json").open("x") as handle:
            handle.write(json.dumps(request) + "\n")
        started = time.monotonic_ns()
        with (
            prefix.with_suffix(".stdout").open("xb") as stdout,
            prefix.with_suffix(".stderr").open("xb") as stderr,
        ):
            result = subprocess.run(
                [config["snapshot_python"], "-I", "-B", config["snapshot_helper"]],
                input=json.dumps(request).encode(),
                stdout=stdout,
                stderr=stderr,
                timeout=120,
                check=False,
            )
        raw["observer_elapsed_ns"] = (
            raw.get("observer_elapsed_ns", 0) + time.monotonic_ns() - started
        )
        if (
            prefix.with_suffix(".stdout").stat().st_size > 128 * 1024
            or prefix.with_suffix(".stderr").stat().st_size > 128 * 1024
        ):
            raise ValueError("SnapshotOutputBound")
        record = json.loads(prefix.with_suffix(".stdout").read_bytes())
        raw["snapshots"].append(record)
        if result.returncode or record["status"] != "verified-development-evidence":
            raise ValueError("SnapshotRefused")

    def counter():
        if config["variant"] != "candidate":
            return None
        value = broker.storage_diagnostics()["last_commit"]["application_bytes"]
        if type(value) is not int or value < 0:
            raise ValueError("NativeCounterType")
        return value

    def refuse(code, action, dispatched=True):
        try:
            action()
        except LocalBrokerError as error:
            result = {"code": error.code, "dispatched": error.dispatched}
            if error.code != code or error.dispatched is not dispatched:
                raise ValueError("UnexpectedRefusalDisposition") from error
            return result
        raise ValueError("ExpectedRefusalMissing")

    def grant():
        return broker.grant(
            {
                "id": "trace-reader",
                "allowed_sources": ["docs", "notes"],
                "policy_revision": "trace-v1",
            },
            limits={"max_proposal_documents": 8},
        )

    try:
        broker = LocalContextBroker(fixture["domain"], **options)
        capture("initialized")
        for source, docs, upstream in (
            ("docs", fixture["docs"], "docs-seed"),
            ("notes", [fixture["counter"]], "notes-seed"),
        ):
            revision = broker.source_revision(source)
            if revision["version"] != "0":
                raise ValueError("SetupPrecondition")
            broker.replace_source(source, revision, docs, provenance(upstream))
            raw["setup"].append(
                {"source": source, "revision": broker.source_revision(source)}
            )
        for edge in fixture["edges"]:
            expected = {
                source: broker.source_revision(source) for source in edge["expected"]
            }
            if {
                source: revision["version"] for source, revision in expected.items()
            } != edge["expected"]:
                raise ValueError("SetupEdgePrecondition")
            resulting = broker.set_edge(
                edge["from"], edge["to"], edge["kind"], True, expected
            )
            if {
                source: revision["version"] for source, revision in resulting.items()
            } != edge["resulting"]:
                raise ValueError("SetupEdgeResult")
            raw["setup"].append({"edge": edge, "revisions": resulting})
        capture("seeded")
        docs = {item["id"]: item for item in fixture["docs"]}
        for update in fixture["updates"]:
            stage = update["label"]
            revision = broker.source_revision("docs")
            if revision["version"] != update["before"]:
                raise ValueError("RegisteredPreconditionMismatch")
            intended = {
                node: item
                for node, item in docs.items()
                if node not in update["removed"]
            }
            intended.update({item["id"]: item for item in update["upserts"]})
            started = time.monotonic_ns()
            if config["variant"] == "candidate":
                broker.patch_source(
                    "docs",
                    revision,
                    update["upserts"],
                    update["removed"],
                    provenance(update["upstream"]),
                )
            else:
                broker.replace_source(
                    "docs",
                    revision,
                    list(intended.values()),
                    provenance(update["upstream"]),
                )
            finished = time.monotonic_ns()
            current = broker.source_revision("docs")
            if current["version"] != update[config["variant"] + "_after"]:
                raise ValueError("RegisteredResultMismatch")
            raw["updates"].append(
                {
                    "label": stage,
                    "status": "ok",
                    "before": revision,
                    "after": current,
                    "started_ns": str(started),
                    "finished_ns": str(finished),
                    "native_application_bytes": counter(),
                }
            )
            docs = intended
            capture(stage)
        connection = grant()
        client = LocalContextClient(connection, timeout=30)
        old_context = client.compile(
            {"query": "", "required": ["d"], "max_tokens": 1024}
        )
        unavailable = refuse(
            "RequiredUnavailable",
            lambda: client.compile(
                {"query": "", "required": ["a"], "max_tokens": 1024}
            ),
        )
        old_revision = broker.source_revision("docs")
        old_config = connection.export()
        broker.close()
        broker = None
        stage = "resume"
        broker = LocalContextBroker(fixture["domain"], **options)
        current = broker.source_revision("docs")
        fresh = LocalContextClient(grant(), timeout=30)
        fresh_context = fresh.compile(
            {"query": "", "required": ["d"], "max_tokens": 1024}
        )
        try:
            blocks = fresh_context["context"]["snapshot"]["blocks"]
            if len(blocks) != 1 or blocks[0]["text"] != fixture["inserted"]["text"]:
                raise ValueError("RecoveredContextMismatch")
            witness = {"text": blocks[0]["text"], "citations": blocks[0]["citations"]}
        finally:
            fresh.forget_ticket(fresh_context["ticket"])
        stale = LocalContextClient(
            LocalBrokerConnection.from_config(
                {**old_config, "port": broker.capabilities()["port"]}
            ),
            timeout=5,
        )
        raw["restore"] = {
            "old_revision": old_revision,
            "current_revision": current,
            "native_application_bytes": counter(),
            "healthy_context": witness,
            "withdrawn_dependency": unavailable,
            "old_cas": refuse(
                "Conflict",
                lambda: broker.replace_source(
                    "docs", old_revision, list(docs.values()), provenance("docs-delete")
                ),
            ),
            "old_grant": refuse(
                "Transport",
                lambda: stale.compile({"query": "", "max_tokens": 1024}),
                False,
            ),
            "old_ticket": refuse(
                "AccessDenied", lambda: fresh.explain(old_context["ticket"])
            ),
        }
        if (
            current["version"] != old_revision["version"]
            or current["epoch"] == old_revision["epoch"]
        ):
            raise ValueError("FreshEqualVersionAuthorityRequired")
        broker.close()
        broker = None
        raw["owner_closed"] = True
        capture("restored-closed")
        raw["status"] = "ok"
    except Exception as error:
        raw["error_class"] = type(error).__name__
        raw["error_code"] = error.code if isinstance(error, LocalBrokerError) else None
        raw["failed_stage"] = stage
    finally:
        if broker is not None:
            try:
                broker.close()
            except Exception as error:
                raw["cleanup_error_class"] = type(error).__name__
        print(json.dumps(raw, separators=(",", ":")))
    return 0 if raw["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
