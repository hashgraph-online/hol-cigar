"""Installed SDK activation of a previously independently verified copied store.

No historical grants, tickets or effect handles are invented by this probe.
"""
from __future__ import annotations

import importlib
import json
from pathlib import Path
import sys
import time
from typing import Any


def public_error(error: BaseException | None) -> dict[str, str] | None:
    if error is None:
        return None
    name = type(error).__name__
    code = getattr(error, "code", name)
    if not isinstance(code, str) or not code.isascii() or len(code) > 128 or not all(
            letter.isalnum() or letter in "_." for letter in code):
        code = name
    return {"class": name, "code": code}


def main() -> int:
    path = Path(sys.argv[1]).resolve(strict=True)
    body = path.read_bytes()
    if len(body) > 65536:
        raise ValueError("ActivationConfigurationBound")
    config: dict[str, Any] = json.loads(body)
    sys.path.insert(0, config["sdk"])
    sdk = importlib.import_module("cigar_sdk")
    if not isinstance(sdk.__file__, str) or Path(sdk.__file__).resolve() != Path(config["sdk"]) / "cigar_sdk/__init__.py":
        raise ValueError("ActivationInstalledImportRequired")
    observations: list[dict[str, Any]] = []
    for _ in range(1):
        options: dict[str, Any] = {"worker_path": config["worker"], "timeout": 10,
            "graph": {"max_documents": 4}, "storage": {"directory": config["directory"],
                "create_directory": False, "max_database_bytes": 8 * 1024**2,
                "max_checkpoint_bytes": 1024**2, "max_journal_records": 3}}
        if config["codec"] == 3:
            options["storage_mode"] = "sqlite-rows.v1"
        broker: Any = None
        primary: BaseException | None = None
        secondary: BaseException | None = None
        row: dict[str, Any] = {}
        try:
            broker = sdk.LocalContextBroker("fixture", **options)
            row = {"epoch": broker.capabilities()["epoch"], "sources": {source: {
                "revision": broker.source_revision(source), "provenance": broker.provenance(source)}
                for source in ("a", "b")}}
            connection = broker.grant({"id": "copied-store-observer", "allowed_sources": ["b"],
                "writable_sources": [], "policy_revision": "synthetic-copy-only"},
                limits={"max_proposal_documents": 4})
            client = sdk.LocalContextClient(connection, timeout=10)
            counterevidence_refusal = None
            try:
                client.compile({"query": "", "required": ["two"], "allowed": ["two"],
                    "max_tokens": 1024, "max_blocks": 1})
            except Exception as error:
                counterevidence_refusal = getattr(error, "code", type(error).__name__)
            row["counterevidence_refusal"] = counterevidence_refusal
            if counterevidence_refusal != "RequiredUnavailable":
                raise ValueError("CopiedCounterevidenceClosureRequired")
            context = client.compile({"query": "", "required": ["independent"], "allowed": ["independent"],
                "max_tokens": 1024, "max_blocks": 1})
            row["blocks"] = context["context"]["snapshot"]["blocks"]
            client.forget_ticket(context["ticket"])
            stale = broker.grant({"id": "copied-store-stale-observer", "allowed_sources": ["a"],
                "writable_sources": [], "policy_revision": "synthetic-copy-only"},
                limits={"max_proposal_documents": 4})
            refusal = None
            try:
                sdk.LocalContextClient(stale, timeout=10).compile({"query": "", "required": ["one"],
                    "allowed": ["one"], "max_tokens": 1024, "max_blocks": 1})
            except Exception as error:
                refusal = getattr(error, "code", type(error).__name__)
            row["dependency_refusal"] = refusal
            if refusal != "Stale":
                raise ValueError("CopiedDependencyUncertaintyRequired")
        except BaseException as error:
            primary = error
        finally:
            start = time.monotonic_ns()
            end = start + 5_000_000_000
            try:
                if broker is not None:
                    broker.close_gracefully(timeout_seconds=max(0.001, (end - time.monotonic_ns()) / 1e9))
            except BaseException as error:
                secondary = error
                if primary is None:
                    primary = error
            row["cleanup"] = {"started_ns": start, "original_end_ns": end,
                "finished_ns": time.monotonic_ns(), "performed": broker is not None,
                "complete": broker is not None and broker.cleanup_complete}
            if primary is None and (not row["cleanup"]["complete"] or row["cleanup"]["finished_ns"] > end):
                primary = ValueError("ActivationOriginalCleanupRequired")
        observations.append(row)
        if primary is not None:
            print(json.dumps({"schema": "cigar.copied-store-sdk-activation.v2", "sdk": "python",
                "codec": config["codec"], "status": "error", "observations": observations,
                "primary": public_error(primary), "cleanup_secondary": public_error(secondary),
                "old_authority_rejection_qualified": False, "release_qualified": False},
                separators=(",", ":"), allow_nan=False), flush=True)
            raise primary
    print(json.dumps({"schema": "cigar.copied-store-sdk-activation.v2", "sdk": "python", "status": "ok",
        "codec": config["codec"], "observations": observations,
        "old_authority_rejection_qualified": False, "release_qualified": False},
        separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
