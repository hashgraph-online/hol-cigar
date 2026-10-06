"""Restore/migration must conserve evidence while discarding transient authority."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any

from store_graph_fixture import identities, run_actor, save, validate_readback
from store_state_evidence import (
    decode,
    encoded,
    evaluate,
    file_identity,
    obj,
    require,
    sha,
)

REFUSALS = {
    "old-grant": "Transport",
    "old-ticket": "AccessDenied",
    "old-submission": "AccessDenied",
    "old-review-ticket": "AccessDenied",
    "old-effect-binding": "AccessDenied",
    "old-agent-proposal": "AccessDenied",
    "old-host-proposal": "AccessDenied",
    "old-staging": "Stale",
    "old-source-revision": "Conflict",
    "old-review-keys": "InvalidInput",
    "second-new-handoff": "Conflict",
}
FILES = (
    "store_restore_authority.py",
    "store_restore_authority_actor.py",
    "store_restore_authority_actor.mjs",
)


def specification() -> dict[str, Any]:
    document = {
        "id": "fact",
        "source": "facts",
        "text": "Retry at most three times.\r\nSynthetic control.\n",
        "start_line": 11,
    }
    provenance = {
        "authority": "synthetic-authority-host",
        "upstream_revision": "fact-1",
        "observed_at_ms": 1,
        "valid_until_ms": None,
        "origin": "host",
        "derived_from": [],
    }
    expected = {
        "schema": "cigar.store-state-expectation.v1",
        "profile": "permanent-evidence.v1",
        "state": {
            "domain": "synthetic-maintenance-authority",
            "sources": [{"source": "facts", "version": 1, "provenance": provenance}],
            "documents": [document],
            "edges": {},
            "edge_owners": {},
        },
    }
    return {"document": document, "provenance": provenance, "expectation": expected}


def validate(receipt: Any, fixture: Any) -> None:
    require(
        receipt["returncode"] == 0
        and receipt["family_gone"] is True
        and receipt["watchdog_error"] is None,
        "AuthorityActorDisposition",
    )
    raw = receipt["raw"]
    validate_readback(raw, fixture["expectation"])
    records = raw["operations"]
    require(len(records) == len(REFUSALS) + 2, "AuthorityControlCoverage")
    prepared = records[0]
    obj(
        prepared,
        (
            "stage",
            "proposal_pending",
            "staging_documents",
            "review_released",
            "binding_current_epoch",
        ),
        ordered=False,
    )
    require(
        prepared["stage"] == "authority-prepared"
        and prepared["proposal_pending"] is True
        and type(prepared["staging_documents"]) is int
        and prepared["staging_documents"] == 1
        and prepared["review_released"] is True
        and prepared["binding_current_epoch"] is True,
        "AuthorityNotPrepared",
    )
    for record, (stage, code) in zip(records[1:-1], REFUSALS.items(), strict=True):
        obj(record, ("stage", "code", "error_class", "dispatched"), ordered=False)
        require(
            record["stage"] == stage
            and record["code"] == code
            and record["error_class"] == "LocalBrokerError",
            "AuthorityRefusal",
        )
        require(
            record["dispatched"] is False
            if stage == "old-grant"
            else record["dispatched"] is None,
            "AuthorityDispatchClassification",
        )
    fresh = records[-1]
    obj(
        fresh,
        (
            "stage",
            "fresh_epoch",
            "old_staging_abort",
            "new_review_release",
            "new_handoff_consumed_once",
            "documents",
        ),
        ordered=False,
    )
    require(
        fresh["stage"] == "fresh-context"
        and fresh["fresh_epoch"] is True
        and fresh["old_staging_abort"] is False
        and fresh["new_review_release"] is True
        and fresh["new_handoff_consumed_once"] is True
        and len(fresh["documents"]) == 1,
        "FreshAuthorityControl",
    )
    doc = fixture["document"]
    observed = fresh["documents"][0]
    citation = observed["citation"]
    require(
        observed["text"] == doc["text"]
        and citation["node_id"] == doc["id"]
        and citation["source"] == doc["source"]
        and citation["document_digest"] == sha(b"cigar.document.v1\0" + encoded(doc))
        and citation["start_line"] == doc["start_line"]
        and citation["end_line"] == doc["start_line"] + 1,
        "AuthorityEvidenceMismatch",
    )


def study(bindings: Any, output: Path) -> dict[str, Any]:
    require(os.name == "posix", "PosixAuthorityProfile")
    require(
        output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
        "AuthorityOutputParent",
    )
    harness = Path(__file__).resolve().parent
    inputs = identities(bindings, harness)
    inputs["authority_harness"] = {
        name: file_identity(harness / name, 1048576)["sha256"] for name in FILES
    }
    output.mkdir(mode=0o700)
    fixture = specification()
    save(output / "expected.json", fixture["expectation"])
    save(
        output / "plan.json",
        {
            "schema": "cigar.restore-authority-plan.v1",
            "inputs": inputs,
            "fixture": fixture,
            "refusals": REFUSALS,
            "sdk_binding": "candidate for every condition",
            "checkpoint_source_worker": "reference",
            "row_source_worker": "candidate",
            "maintenance_activation_worker": "candidate",
            "real_effect_dispatch": False,
            "raw_authority_export": False,
            "release_qualified": False,
        },
    )
    cases = (
        (
            "checkpoint-restore",
            "reference",
            "sqlite-checkpoint.v1",
            "restore",
            "sqlite-checkpoint.v1",
        ),
        ("rows-restore", "candidate", "sqlite-rows.v1", "restore", "sqlite-rows.v1"),
        (
            "checkpoint-migrate",
            "reference",
            "sqlite-checkpoint.v1",
            "migrate_to_rows",
            "sqlite-rows.v1",
        ),
    )
    rows = []
    for runtime in ("python", "node"):
        for case, source_variant, mode, operation, target_mode in cases:
            directory = output / f"{runtime}-{case}"
            directory.mkdir(mode=0o700)
            row: dict[str, Any] = {
                "runtime": runtime,
                "case": case,
                "status": "error",
                "error_code": None,
            }
            rows.append(row)
            config = {
                "directory": str(directory),
                "domain": fixture["expectation"]["state"]["domain"],
                "document": fixture["document"],
                "provenance": fixture["provenance"],
                "sdk": bindings["variants"]["candidate"][runtime + "_sdk"],
                "source_worker": bindings["variants"][source_variant]["worker"],
                "worker": bindings["variants"]["candidate"]["worker"],
                "storage_mode": mode,
                "operation": operation,
                "target_mode": target_mode,
            }
            command = [
                bindings[runtime],
                str(
                    harness
                    / (
                        "store_restore_authority_actor.py"
                        if runtime == "python"
                        else "store_restore_authority_actor.mjs"
                    )
                ),
            ]
            try:
                receipt = run_actor(directory / "actor", command, config)
                validate(receipt, fixture)
                evidence = []
                for store in ("source", "backup", "target"):
                    decoded = evaluate(
                        directory / store / "broker.sqlite3", output / "expected.json"
                    )
                    save(directory / (store + "-evidence.json"), decoded)
                    require(
                        decoded["status"] == "verified-development-evidence",
                        "AuthorityClosedEvidence",
                    )
                    evidence.append(decoded)
                require(
                    len({item["state_sha256"] for item in evidence}) == 1
                    and evidence[0]["inputs"]["database"]["sha256"]
                    == evidence[1]["inputs"]["database"]["sha256"],
                    "AuthorityOriginalCopyOrState",
                )
                require(
                    evidence[2]["sequence"]
                    == (
                        2
                        if operation == "migrate_to_rows"
                        else evidence[0]["sequence"] + 1
                    ),
                    "AuthorityTransientStatePersisted",
                )
                row.update(
                    {
                        "status": "verified-development-evidence",
                        "refusal_controls": len(REFUSALS),
                        "fresh_authority": True,
                        "evidence_preserved": True,
                        "uncommitted_staging_discarded": True,
                        "new_review_release": True,
                        "new_synthetic_handoff_once": True,
                        "state_sha256": evidence[2]["state_sha256"],
                    }
                )
            except (ValueError, OSError, KeyError, TypeError) as error:
                row["error_code"] = (
                    str(error)
                    if type(error).__name__ == "InvalidEvidence"
                    else type(error).__name__
                )
            save(directory / "result.json", row)
    final = identities(bindings, harness)
    final["authority_harness"] = {
        name: file_identity(harness / name, 1048576)["sha256"] for name in FILES
    }
    result = {
        "schema": "cigar.restore-authority-result.v1",
        "all_passed": inputs == final
        and all(row["status"] == "verified-development-evidence" for row in rows),
        "input_stable": inputs == final,
        "conditions": rows,
        "real_effect_dispatch": False,
        "raw_authority_export": False,
        "release_qualified": False,
        "durability_qualified": False,
        "performance_qualified": False,
    }
    save(output / "result.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    file_identity(args.bindings, 1048576)
    result = study(decode(args.bindings.read_bytes(), 1048576), args.output)
    print(encoded(result).decode())
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
