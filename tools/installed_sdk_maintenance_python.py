"""Bundled-worker maintenance probe, executed only inside a fresh wheel consumer."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, cast

import cigar_sdk
from cigar_sdk import LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.local_runtime import bundled_worker


def load(path: Path) -> dict[str, Any]:
    if path.stat().st_size > 65536:
        raise ValueError("fixture or seed exceeds bound")
    return cast(dict[str, Any], json.loads(path.read_bytes()))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("prepare", "activate"), required=True)
    parser.add_argument("--mode", choices=("sqlite-checkpoint.v1", "sqlite-rows.v1"), required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--seed", type=Path)
    parser.add_argument("--receipts", choices=("retained", "discarded"), default="retained")
    args = parser.parse_args()
    fixture = load(args.fixture)
    assert fixture["schema"] == "cigar.installed-maintenance-fixture.v1"
    assert args.directory.is_absolute() and args.directory.resolve() == args.directory
    assert cigar_sdk.__file__ is not None
    package = Path(cigar_sdk.__file__).resolve().parent
    worker = bundled_worker()
    assert worker.is_relative_to(package)
    result: dict[str, Any] = {
        "schema": "cigar.installed-maintenance-probe.v1", "runtime": "python", "phase": args.phase,
        "mode": args.mode, "directory": str(args.directory), "package_root": str(package),
        "worker_path": str(worker), "worker_sha256": hashlib.sha256(worker.read_bytes()).hexdigest(),
    }
    storage: dict[str, Any] = {"directory": str(args.directory)}
    if args.phase == "prepare":
        assert not args.directory.exists()
        storage.update(create_directory=True, max_journal_records=3)
    else:
        assert args.seed is not None and args.directory.is_dir()
    with LocalContextBroker(fixture["domain"], storage_mode=args.mode, storage=cast(Any, storage)) as broker:
        assert "source_delta_receipts.v1" in broker.capabilities()["capabilities"]
        if args.phase == "prepare":
            broker.replace_source("docs", broker.source_revision("docs"), [fixture["initial"]], fixture["provenance"])
            old = broker.source_revision("docs")
            identity = broker.prepare_source_delta("docs", old, [fixture["updated"]], [], fixture["provenance"])
            broker.patch_source_checked(identity, "docs", old, [fixture["updated"]], [], fixture["provenance"])
            proof = broker.source_delta_receipt(identity)
            assert proof["status"] == "admitted"
            broker.replace_source("docs", broker.source_revision("docs"), [fixture["updated"]], fixture["provenance"])
            assert broker.source_delta_receipt(identity) == proof
            result.update(identity=identity, old_revision=old, proof=proof)
        else:
            seed = load(args.seed)
            identity, old = seed["identity"], seed["old_revision"]
            actual = broker.source_delta_receipt(identity)
            if args.receipts == "retained":
                assert actual == seed["proof"]
            else:
                assert actual["status"] == "unknown"
            result["receipt_status"] = actual["status"]
            assert broker.source_revision("docs")["epoch"] != old["epoch"]
            try:
                broker.patch_source_checked(identity, "docs", old, [fixture["updated"]], [], fixture["provenance"])
                raise AssertionError("stale checked intent accepted")
            except LocalBrokerError as error:
                assert error.code == "Conflict"
            result["stale_cas_refusal"] = "Conflict"
        revision = broker.source_revision("docs")
        assert revision["version"] == "2"
        assert broker.provenance("docs") == fixture["provenance"]
        client = LocalContextClient(broker.grant({"id": "installed-agent", "allowed_sources": ["docs"],
                                               "policy_revision": "synthetic-installed-policy"}), max_pending=1)
        context = client.compile({"query": "updated", "required": [fixture["updated"]["id"]]})
        assert context["context"]["snapshot"]["stats"]["documents"] == 1
        assert "Updated installed control." in context["rendered"] and "Café evidence." in context["rendered"]
        try:
            client.revalidate("x" * (3 * 1024 * 1024))
            raise AssertionError("oversized frame admitted")
        except LocalBrokerError as error:
            assert error.code == "LimitExceeded" and error.dispatched is False
        assert client.diagnostics()["pending"] == 0
        client.revalidate(context["ticket"])
        client.forget_ticket(context["ticket"])
        result.update(revision=revision, provenance=broker.provenance("docs"), encoder_refusal="LimitExceeded",
                      pending=client.diagnostics()["pending"], following_call_completed=True)
    assert broker.cleanup_complete
    result["cleanup_complete"] = True
    result["database_sha256"] = hashlib.sha256((args.directory / "broker.sqlite3").read_bytes()).hexdigest()
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
