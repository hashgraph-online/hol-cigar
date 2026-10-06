"""Private explicit-SDK graph fixture actor; no grant or context ticket is emitted."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, cast


def main() -> int:
    body = sys.stdin.buffer.readline(1024 * 1024 + 1)
    if len(body) > 1024 * 1024 or not body.endswith(b"\n"):
        raise ValueError("BoundedConfigurationRequired")
    config: dict[str, Any] = json.loads(body)
    sys.path.insert(0, config["sdk"])
    import cigar_sdk
    from cigar_sdk import LocalBrokerSourceProvenance, LocalContextBroker

    if (
        Path(cigar_sdk.__file__).resolve()
        != (Path(config["sdk"]) / "cigar_sdk/__init__.py").resolve()
    ):
        raise ValueError("UnexpectedSdkImport")
    result: dict[str, Any] = {
        "status": "error",
        "error_code": None,
        "operations": [],
        "sources": {},
        "owner_closed": False,
    }
    broker = None
    attempted_index = None
    mutation_entered = False
    try:
        options: dict[str, Any] = {
            "worker_path": config["worker"],
            "timeout": 15,
            "graph": {"max_documents": config["max_documents"]},
            "storage": {
                **config.get("storage_options", {}),
                "directory": config["directory"],
                "create_directory": config["mode"] == "populate",
            },
        }
        if config["storage_mode"] == "sqlite-rows.v1":
            options["storage_mode"] = "sqlite-rows.v1"
        broker = LocalContextBroker(config["domain"], **options)
        for index, operation in enumerate(
            config["operations"] if config["mode"] == "populate" else []
        ):
            attempted_index = index
            mutation_entered = False
            before = {
                name: broker.source_revision(name) for name in operation["before"]
            }
            if {name: value["version"] for name, value in before.items()} != operation[
                "before"
            ]:
                raise ValueError("RegisteredPreconditionMismatch")
            if operation["op"] == "replace":
                provenance = dict(operation["provenance"])
                provenance["derived_from"] = [
                    {
                        "source": dep["source"],
                        "revision": {
                            "epoch": broker.source_revision(dep["source"])["epoch"],
                            "version": str(dep["version"]),
                        },
                    }
                    for dep in provenance["derived_from"]
                ]
                mutation_entered = True
                reply = broker.replace_source(
                    operation["source"],
                    before[operation["source"]],
                    operation["documents"],
                    cast(LocalBrokerSourceProvenance, provenance),
                )
                revisions = {operation["source"]: reply["revision"]}
            else:
                mutation_entered = True
                revisions = broker.set_edge(
                    operation["from"],
                    operation["to"],
                    operation["kind"],
                    operation["present"],
                    before,
                )
            result["operations"].append({"index": index, "revisions": revisions})
            if {
                name: value["version"] for name, value in revisions.items()
            } != operation["after"]:
                raise ValueError("RegisteredResultMismatch")
        result["sources"] = {
            name: {
                "revision": broker.source_revision(name),
                "provenance": broker.provenance(name),
            }
            for name in config["sources"]
        }
        result["status"] = "ok"
    except Exception as error:
        result["error_code"] = getattr(error, "code", type(error).__name__)
        if config.get("capture_mutation_failure") is True and mutation_entered:
            result["operations"].append(
                {
                    "index": attempted_index,
                    "error_code": result["error_code"],
                    "error_class": type(error).__name__,
                    "dispatched": getattr(error, "dispatched", "missing"),
                }
            )
    finally:
        if broker is not None:
            try:
                broker.close()
                result["owner_closed"] = True
            except Exception as error:
                result["status"] = "error"
                result["error_code"] = type(error).__name__
        else:
            result["owner_closed"] = True
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
