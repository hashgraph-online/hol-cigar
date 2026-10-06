"""Explicit-SDK synthetic freshness actor; never emits tickets or grants."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Any, cast


def main() -> int:
    body = sys.stdin.buffer.readline(1024 * 1024 + 1)
    if len(body) > 1024 * 1024 or not body.endswith(b"\n"):
        raise ValueError("BoundedConfigurationRequired")
    config: dict[str, Any] = json.loads(body)
    sys.path.insert(0, config["sdk"])
    import cigar_sdk
    from cigar_sdk import (
        LocalBrokerSourceProvenance,
        LocalContextBroker,
        LocalContextClient,
    )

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
    try:
        options: dict[str, Any] = {
            "worker_path": config["worker"],
            "timeout": 15,
            "graph": {"max_documents": 4},
            "storage": {
                "directory": config["directory"],
                "create_directory": config["mode"] == "populate",
            },
        }
        if config["storage_mode"] == "sqlite-rows.v1":
            options["storage_mode"] = "sqlite-rows.v1"
        broker = LocalContextBroker(config["domain"], **options)
        if config["mode"] == "populate":
            provenance = config["provenance"]
            # Native admission is a separate control: past provenance must not
            # be installed as a convenient way to manufacture stale evidence.
            expired = cast(
                LocalBrokerSourceProvenance,
                {**provenance, "observed_at_ms": 1, "valid_until_ms": 2},
            )
            try:
                broker.replace_source(
                    "finite",
                    broker.source_revision("finite"),
                    [config["document"]],
                    expired,
                )
                code = None
            except Exception as error:
                code = getattr(error, "code", type(error).__name__)
            result["operations"].append({"stage": "expired_admission", "code": code})
            if code != "Stale" or broker.source_revision("finite")["version"] != "0":
                raise ValueError("ExpiredAdmissionControl")
            broker.replace_source(
                "finite",
                broker.source_revision("finite"),
                [config["document"]],
                provenance,
            )
        result["sources"] = {
            "finite": {
                "revision": broker.source_revision("finite"),
                "provenance": broker.provenance("finite"),
            }
        }
        client = LocalContextClient(
            broker.grant(
                {
                    "id": "freshness-reader",
                    "allowed_sources": ["finite"],
                    "policy_revision": "synthetic",
                },
                limits={"max_proposal_documents": 1},
            ),
            timeout=15,
        )
        context = None
        started = time.time_ns() // 1_000_000
        code = None
        try:
            context = client.compile(
                {
                    "query": "",
                    "required": ["finite-doc"],
                    "allowed": ["finite-doc"],
                    "max_tokens": 1024,
                    "max_blocks": 1,
                }
            )
        except Exception as error:
            code = getattr(error, "code", type(error).__name__)
        finished = time.time_ns() // 1_000_000
        documents = []
        if context is not None:
            try:
                for block in context["context"]["snapshot"]["blocks"]:
                    for citation in block["citations"]:
                        documents.append({"text": block["text"], "citation": citation})
            finally:
                client.forget_ticket(context["ticket"])
        result["operations"].append(
            {
                "stage": "compile",
                "code": code,
                "started_at_ms": started,
                "finished_at_ms": finished,
                "documents": documents,
            }
        )
        result["status"] = "ok"
    except Exception as error:
        result["error_code"] = getattr(error, "code", type(error).__name__)
    finally:
        if broker is not None:
            try:
                broker.close()
                result["owner_closed"] = True
            except Exception as error:
                result["error_code"] = type(error).__name__
                result["status"] = "error"
        else:
            result["owner_closed"] = True
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
