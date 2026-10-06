"""Offline fixture oracle for reference-app output; imports no CIGAR SDK.

These public teaching fixtures are not a held-out benefit evaluation. This
verifier establishes fixture correspondence, citations and denial journeys;
independent tokenization, model truth and usability remain separate gates.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def identity(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def document_digest(document: dict[str, Any]) -> str:
    # Independent implementation of cigar.document.v1's published wire identity.
    fields = {
        "id": document["id"],
        "source": document["source"],
        "text": document["text"],
        "start_line": document.get("start_line", 1),
    }
    wire = json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(b"cigar.document.v1\0" + wire).hexdigest()


def check_evidence(value: Any, documents: list[dict[str, Any]]) -> None:
    require(
        type(value) is dict
        and set(value) == {"blocks", "rendered", "rendered_tokens", "budget"},
        "invalid evidence journal",
    )
    require(
        value["budget"] == 1024
        and type(value["rendered_tokens"]) is int
        and 0 < value["rendered_tokens"] <= 1024,
        "invalid reported budget",
    )
    require(
        type(value["rendered"]) is str and len(value["rendered"].encode()) <= 65536,
        "invalid rendered evidence",
    )
    require(
        type(value["blocks"]) is list and len(value["blocks"]) == len(documents),
        "missing or extra closure evidence",
    )
    expected = {document["id"]: document for document in documents}
    seen: set[str] = set()
    for block in value["blocks"]:
        require(
            type(block) is dict and set(block) == {"text", "citations"},
            "invalid evidence block",
        )
        require(
            type(block["citations"]) is list and len(block["citations"]) == 1,
            "invalid citation count",
        )
        citation = block["citations"][0]
        require(
            type(citation) is dict
            and set(citation)
            == {"node_id", "source", "document_digest", "start_line", "end_line"},
            "invalid citation",
        )
        node = citation["node_id"]
        require(
            type(node) is str and node in expected and node not in seen,
            "unexpected or duplicate evidence",
        )
        seen.add(node)
        document = expected[node]
        start = document.get("start_line", 1)
        require(
            block["text"] == document["text"] and document["text"] in value["rendered"],
            "invented or missing text",
        )
        require(
            citation["source"] == document["source"]
            and citation["document_digest"] == document_digest(document),
            "citation identity does not match target fixture",
        )
        require(
            type(citation["start_line"]) is int
            and type(citation["end_line"]) is int
            and citation["start_line"] == start
            and citation["end_line"] == start + len(document["text"].splitlines()) - 1,
            "citation range does not match target fixture",
        )
    require(seen == set(expected), "missing dependency or counterevidence")


def evaluate(output: Any, fixture: Any) -> dict[str, Any]:
    require(
        type(fixture) is dict
        and fixture.get("schema") == "cigar.reference-app-fixtures.v1",
        "invalid fixture",
    )
    require(
        type(output) is dict
        and set(output)
        == {"schema", "application", "runtime", "fixture_sha256", "result"},
        "invalid app journal",
    )
    require(
        output["schema"] == "cigar.reference-app-result.v1"
        and output["runtime"] in {"python", "node"},
        "invalid app identity",
    )
    require(output["fixture_sha256"] == identity(fixture), "different fixture input")
    name, result = output["application"], output["result"]
    require(
        name in {"department", "engineering", "launch"} and type(result) is dict,
        "invalid app result",
    )
    target = fixture[name]
    if name == "department":
        require(
            set(result)
            == {
                "evidence",
                "hr_evidence",
                "updated_evidence",
                "reviewed",
                "unreviewed",
                "unsupported",
                "private_denial",
                "expired_denial",
                "stale_denial",
                "revoked_denial",
                "revoke_applied",
                "revoked_dispatched",
            },
            "invalid department journal",
        )
        check_evidence(result["evidence"], target["documents"][:2])
        check_evidence(result["hr_evidence"], [target["documents"][2]])
        check_evidence(
            result["updated_evidence"], [target["replacement"], target["documents"][1]]
        )
        require(
            result["reviewed"] == "release"
            and result["unreviewed"] == result["unsupported"] == "abstain",
            "review boundary failed",
        )
        require(
            result["private_denial"] == "RequiredUnavailable"
            and result["revoked_denial"] == "Transport"
            and result["revoke_applied"] is True
            and result["revoked_dispatched"] is False,
            "employee scope failed",
        )
        require(
            result["expired_denial"] == result["stale_denial"] == "Stale",
            "freshness boundary failed",
        )
        require(
            "SYNTHETIC_PRIVATE" not in json.dumps(result["evidence"]),
            "private payroll disclosed",
        )
    elif name == "engineering":
        require(
            set(result)
            == {
                "evidence",
                "updated_evidence",
                "reviewed",
                "unsupported",
                "prov_json",
                "prov_turtle",
                "budget_denial",
                "stale_denial",
                "cas_denial",
                "delta",
            },
            "invalid engineering journal",
        )
        check_evidence(result["evidence"], target["documents"])
        check_evidence(
            result["updated_evidence"],
            [target["replacement"], *target["documents"][1:]],
        )
        require(
            result["reviewed"] == "release" and result["unsupported"] == "abstain",
            "review boundary failed",
        )
        require(
            result["budget_denial"] == "BudgetUnsatisfiable"
            and result["stale_denial"] == "Stale"
            and result["cas_denial"] == "Conflict",
            "update or budget boundary failed",
        )
        require(
            result["delta"]
            == {"inserted": 0, "replaced": 1, "removed": 0, "unchanged": 0},
            "wrong incremental update",
        )
        # Independent PROV/RDF parsers run in the adapter suite, not this stdlib oracle.
        prov = json.loads(result["prov_json"])
        require(
            type(prov) is dict
            and len(prov.get("entity", {})) == 6
            and len(prov.get("used", {})) == 3,
            "incomplete PROV evidence export",
        )
        require(
            type(result["prov_turtle"]) is str
            and "http://www.w3.org/ns/prov#" in result["prov_turtle"],
            "missing PROV namespace",
        )
    else:
        require(
            set(result)
            == {
                "workers",
                "agents",
                "packets",
                "assembled",
                "initial_state",
                "after_origin_change",
                "external_effects",
            },
            "invalid launch journal",
        )
        require(
            (result["workers"], result["agents"], result["external_effects"])
            == (3, 6, 0),
            "wrong launch topology",
        )
        require(
            (result["initial_state"], result["after_origin_change"])
            == ("ready", "blocked"),
            "coordinator freshness failed",
        )
        require(
            type(result["packets"]) is list and len(result["packets"]) == 3,
            "incomplete launch packets",
        )
        for packet, team, document in zip(
            result["packets"], target["departments"], target["documents"], strict=True
        ):
            require(
                type(packet) is dict
                and set(packet)
                == {
                    "department",
                    "claim",
                    "evidence",
                    "review",
                    "unreviewed",
                    "foreign_ticket_denial",
                },
                "invalid launch packet",
            )
            require(
                packet["department"] == team and packet["claim"] == document["text"],
                "wrong packet target state",
            )
            require(
                packet["review"] == "release"
                and packet["unreviewed"] == "abstain"
                and packet["foreign_ticket_denial"] == "AccessDenied",
                "packet review or ticket scope failed",
            )
            check_evidence(packet["evidence"], [document, target["policy"]])
        transferred = [
            {
                "id": "received-" + team,
                "source": "reviewed-" + team,
                "text": document["text"],
            }
            for team, document in zip(
                target["departments"][:2], target["documents"][:2], strict=True
            )
        ]
        check_evidence(
            result["assembled"],
            [target["documents"][2], target["policy"], *transferred],
        )
    return {
        "schema": "cigar.reference-app-evaluation.v1",
        "application": name,
        "runtime": output["runtime"],
        "fixture_checks_passed": True,
        "release_qualification": False,
        "held_out_benefit_evidence": False,
        "independent_tokenizer_check": False,
        "fixture_sha256": identity(fixture),
        "journal_sha256": identity(output),
    }


def load(path: Path) -> Any:
    data = path.read_bytes()
    require(len(data) <= 1024 * 1024, "journal exceeds limit")

    def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    return json.loads(data.decode("utf-8"), object_pairs_hook=members)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--journal", type=Path, required=True)
    arguments = parser.parse_args()
    print(
        json.dumps(
            evaluate(load(arguments.journal), load(arguments.fixture)), sort_keys=True
        )
    )


if __name__ == "__main__":
    main()
