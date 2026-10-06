"""Synthetic graph phase actor; selected SDK, ordinary host CAS, no retries."""

import json
from pathlib import Path
import subprocess
import sys


def main():
    body = sys.stdin.buffer.readline(4 * 1024 * 1024 + 1)
    if len(body) > 4 * 1024 * 1024 or not body.endswith(b"\n"):
        raise ValueError("BoundedConfigurationRequired")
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
        raise ValueError("UnexpectedSdkImport")
    raw = {
        "status": "error",
        "operations": [],
        "snapshots": [],
        "refusals": [],
        "sdk_loaded_from": cigar_sdk.__file__,
        "restore": None,
    }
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
    stage = "initialization"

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
        prefix.with_suffix(".config.json").open("x").write(json.dumps(request) + "\n")
        try:
            result = subprocess.run(
                [config["snapshot_python"], "-I", "-B", config["snapshot_helper"]],
                input=json.dumps(request).encode(),
                capture_output=True,
                timeout=120,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            prefix.with_suffix(".stdout").open("xb").write(error.stdout or b"")
            prefix.with_suffix(".stderr").open("xb").write(error.stderr or b"")
            raise
        prefix.with_suffix(".stdout").open("xb").write(result.stdout)
        prefix.with_suffix(".stderr").open("xb").write(result.stderr)
        record = json.loads(result.stdout)
        raw["snapshots"].append(record)
        if result.returncode or record["status"] != "verified-development-evidence":
            raise ValueError("SnapshotRefused")

    def grant(identity, sources):
        return broker.grant(
            {
                "id": identity,
                "allowed_sources": sources,
                "policy_revision": "graph-phase",
            },
            limits={"max_proposal_documents": 8},
        )

    def refuse(label, action):
        try:
            action()
        except LocalBrokerError as error:
            raw["refusals"].append(
                {"label": label, "code": error.code, "dispatched": error.dispatched}
            )
            expected_code = (
                "Conflict"
                if label == "old-cas"
                else "Transport"
                if label == "old-grant"
                else "AccessDenied"
                if label in ("hijack", "last-reference-hijack", "old-ticket")
                else "RequiredUnavailable"
            )
            if error.code != expected_code or error.dispatched is not (
                False if expected_code == "Transport" else True
            ):
                raise ValueError("UnexpectedRefusalDisposition") from error
            return
        raise ValueError("ExpectedRefusal:" + label)

    def context(client, ids, expected):
        response = client.compile(
            {"query": "", "required": ids, "max_tokens": 16384, "max_blocks": 8}
        )
        try:
            blocks = response["context"]["snapshot"]["blocks"]
            observed = {}
            for block in blocks:
                for citation in block["citations"]:
                    identity = citation["node_id"]
                    if (
                        identity in observed
                        or identity not in expected
                        or block["text"] != expected[identity]["text"]
                    ):
                        raise ValueError("ContextEvidenceMismatch")
                    observed[identity] = {"text": block["text"], "citation": citation}
            if set(observed) != set(expected):
                raise ValueError("ContextClosureMismatch")
            return observed
        finally:
            client.forget_ticket(response["ticket"])

    try:
        broker = LocalContextBroker(config["fixture"]["domain"], **options)
        for index, operation in enumerate(config["fixture"]["operations"]):
            stage = "operation-" + str(index)
            before = {
                source: broker.source_revision(source) for source in operation["before"]
            }
            if {name: value["version"] for name, value in before.items()} != {
                name: str(version) for name, version in operation["before"].items()
            }:
                raise ValueError("RegisteredPreconditionMismatch")
            if operation["op"] == "edge":
                revisions = broker.set_edge(
                    operation["from"],
                    operation["to"],
                    operation["kind"],
                    operation["present"],
                    before,
                )
            else:
                if operation["op"] == "replace":
                    reply = broker.replace_source(
                        operation["source"],
                        before[operation["source"]],
                        operation["documents"],
                        operation["provenance"],
                    )
                elif config["variant"] == "reference":
                    retained = [
                        document
                        for document in config["fixture"]["operations"][0]["documents"]
                        if document["id"] != "a"
                    ]
                    reply = broker.replace_source(
                        operation["source"],
                        before[operation["source"]],
                        [*operation["documents"], *retained],
                        operation["provenance"],
                    )
                else:
                    reply = broker.patch_source(
                        operation["source"],
                        before[operation["source"]],
                        operation["documents"],
                        operation["removed"],
                        operation["provenance"],
                    )
                revisions = {operation["source"]: reply["revision"]}
            if {name: value["version"] for name, value in revisions.items()} != {
                name: str(version) for name, version in operation["after"].items()
            }:
                raise ValueError("RegisteredResultMismatch")
            raw["operations"].append({"index": index, "revisions": revisions})
            if (
                operation["op"] == "edge"
                and operation["kind"] == "requires"
                and operation["present"] is False
            ):
                before_refusal = {
                    source: broker.source_revision(source)
                    for source in config["fixture"]["sources"]
                }
                refuse(
                    "last-reference-hijack",
                    lambda: broker.replace_source(
                        "replacement",
                        before_refusal["replacement"],
                        [config["fixture"]["hijack_document"]],
                        config["fixture"]["operations"][0]["provenance"],
                    ),
                )
                after_refusal = {
                    source: broker.source_revision(source)
                    for source in config["fixture"]["sources"]
                }
                if after_refusal != before_refusal:
                    raise ValueError("RefusalMutatedSource")
                raw["last_reference_revisions"] = after_refusal
            if "snapshot" in operation:
                label = operation["snapshot"]
                full = LocalContextClient(
                    grant("full-" + label, config["fixture"]["sources"]), timeout=30
                )
                narrow = LocalContextClient(
                    grant("narrow-" + label, ["independent"]), timeout=30
                )
                refuse(
                    "scope-" + label,
                    lambda: narrow.compile(
                        {"query": "", "required": ["a"], "max_tokens": 1024}
                    ),
                )
                if label == "withdrawn":
                    refuse(
                        "withdrawn-required",
                        lambda: full.compile(
                            {"query": "", "required": ["a"], "max_tokens": 1024}
                        ),
                    )
                    zero = {
                        source: broker.source_revision(source)
                        for source in config["fixture"]["sources"]
                    }
                    refuse(
                        "hijack",
                        lambda: broker.replace_source(
                            "replacement",
                            zero["replacement"],
                            [config["fixture"]["hijack_document"]],
                            operation["provenance"],
                        ),
                    )
                    after_hijack = {
                        source: broker.source_revision(source)
                        for source in config["fixture"]["sources"]
                    }
                    raw["hijack_revisions"] = {"before": zero, "after": after_hijack}
                    if after_hijack != zero:
                        raise ValueError("RefusalMutatedSource")
                else:
                    expected = {
                        doc["id"]: doc
                        for doc in config["expectations"][label]["state"]["documents"]
                    }
                    raw[label + "_context"] = context(full, ["a", "c", "b"], expected)
                capture(label)
        stage = "recovery"
        old_revision = broker.source_revision("left")
        connection = grant("old-owner", config["fixture"]["sources"])
        old_client = LocalContextClient(connection, timeout=30)
        old_ticket = old_client.compile(
            {"query": "", "required": ["c"], "max_tokens": 1024}
        )["ticket"]
        old_config = connection.export()
        broker.close()
        if not broker.cleanup_complete:
            raise ValueError("OwnerCleanupIncomplete")
        broker = LocalContextBroker(config["fixture"]["domain"], **options)
        fresh = LocalContextClient(
            grant("fresh-owner", config["fixture"]["sources"]), timeout=30
        )
        narrow = LocalContextClient(
            grant("narrow-restored", ["independent"]), timeout=30
        )
        refuse(
            "scope-restored-closed",
            lambda: narrow.compile(
                {"query": "", "required": ["a"], "max_tokens": 1024}
            ),
        )
        expected = {
            doc["id"]: doc
            for doc in config["expectations"]["updated"]["state"]["documents"]
        }
        recovered = context(fresh, ["a", "c", "b"], expected)
        current = broker.source_revision("left")
        if (
            current["version"] != "8"
            or old_revision["version"] != "8"
            or current["epoch"] == old_revision["epoch"]
        ):
            raise ValueError("RecoveryRevisionMismatch")
        refuse(
            "old-cas",
            lambda: broker.replace_source(
                "left",
                old_revision,
                [],
                config["fixture"]["operations"][0]["provenance"],
            ),
        )
        stale = LocalContextClient(
            LocalBrokerConnection.from_config(
                {**old_config, "port": broker.capabilities()["port"]}
            ),
            timeout=5,
        )
        refuse("old-grant", lambda: stale.compile({"query": "", "max_tokens": 1024}))
        refuse("old-ticket", lambda: fresh.explain(old_ticket))
        raw["restore"] = {
            "old_revision": old_revision,
            "current_revision": current,
            "context": recovered,
        }
        raw["status"] = "ok"
    except Exception as error:
        raw["error"] = {
            "class": type(error).__name__,
            "code": getattr(error, "code", None),
            "stage": stage,
        }
    finally:
        if broker is not None:
            try:
                broker.close()
                raw["owner_closed"] = broker.cleanup_complete
                if raw["status"] == "ok" and broker.cleanup_complete:
                    capture("restored-closed")
            except Exception as error:
                raw["cleanup_error"] = {
                    "class": type(error).__name__,
                    "code": getattr(error, "code", None),
                    "stage": "cleanup",
                }
                raw["status"] = "error"
        print(json.dumps(raw))
    return 0 if raw["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
