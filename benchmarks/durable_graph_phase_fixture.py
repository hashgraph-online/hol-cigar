"""Separately selected permanent graph correctness schedule; no performance rows."""

from __future__ import annotations

import copy
from typing import Any

from store_state_evidence import expected_projection

DOMAIN = "durable-graph-phase"
PHASES = ("withdrawn", "reassigned", "updated", "restored-closed")
SEQUENCES = (8, 11, 13, 14)


def provenance(revision: str) -> dict[str, Any]:
    return {
        "authority": DOMAIN,
        "upstream_revision": revision,
        "observed_at_ms": 1,
        "valid_until_ms": None,
        "origin": "host",
        "derived_from": [],
    }


def document(identity: str, source: str, text: str) -> dict[str, Any]:
    return {"id": identity, "source": source, "text": text, "start_line": 3}


def fixture() -> dict[str, Any]:
    a = document("a", "left", "Primary Ω\r\nline two\r\n")
    c = document("c", "left", "Supporting café\r\n")
    b = document("b", "right", "Required β\r\n")
    d = document("d", "independent", "Counter δ\r\n")
    replacement = document("b", "replacement", "Replacement β\r\n")
    updated = document("a", "left", "Updated Ω\r\nline two\r\n")
    operations = [
        {
            "op": "replace",
            "source": "left",
            "documents": [a, c],
            "before": {"left": 0},
            "after": {"left": 1},
            "provenance": provenance("left-seed"),
        },
        {
            "op": "replace",
            "source": "right",
            "documents": [b],
            "before": {"right": 0},
            "after": {"right": 1},
            "provenance": provenance("right-seed"),
        },
        {
            "op": "replace",
            "source": "independent",
            "documents": [d],
            "before": {"independent": 0},
            "after": {"independent": 1},
            "provenance": provenance("independent-seed"),
        },
        {
            "op": "edge",
            "from": "a",
            "to": "b",
            "kind": "requires",
            "present": True,
            "before": {"left": 1},
            "after": {"left": 2},
        },
        {
            "op": "edge",
            "from": "c",
            "to": "b",
            "kind": "supports",
            "present": True,
            "before": {"left": 2},
            "after": {"left": 3},
        },
        {
            "op": "edge",
            "from": "a",
            "to": "d",
            "kind": "contradicts",
            "present": True,
            "before": {"independent": 1, "left": 3},
            "after": {"independent": 2, "left": 4},
        },
        {
            "op": "replace",
            "source": "right",
            "documents": [],
            "before": {"right": 1},
            "after": {"right": 2},
            "provenance": provenance("right-withdrawn"),
            "snapshot": "withdrawn",
        },
        {
            "op": "edge",
            "from": "a",
            "to": "b",
            "kind": "requires",
            "present": False,
            "before": {"left": 4},
            "after": {"left": 5},
        },
        {
            "op": "edge",
            "from": "c",
            "to": "b",
            "kind": "supports",
            "present": False,
            "before": {"left": 5},
            "after": {"left": 6},
        },
        {
            "op": "replace",
            "source": "replacement",
            "documents": [replacement],
            "before": {"replacement": 0},
            "after": {"replacement": 1},
            "provenance": provenance("replacement-seed"),
            "snapshot": "reassigned",
        },
        {
            "op": "edge",
            "from": "c",
            "to": "b",
            "kind": "supports",
            "present": True,
            "before": {"left": 6},
            "after": {"left": 7},
        },
        {
            "op": "patch",
            "source": "left",
            "documents": [updated],
            "removed": [],
            "before": {"left": 7},
            "after": {"left": 8},
            "provenance": provenance("left-updated"),
            "snapshot": "updated",
        },
    ]
    return {
        "schema": "cigar.durable-graph-phase.v1",
        "domain": DOMAIN,
        "operations": operations,
        "sources": ["independent", "left", "replacement", "right"],
        "hijack_document": replacement,
        "journal_limit": 3,
        "release_qualified": False,
    }


def relation_owners(
    edges: dict[str, set[tuple[str, str]]],
    previous: dict[str, str],
    docs: dict[str, Any],
) -> dict[str, str]:
    referenced = {
        name
        for origin, values in edges.items()
        for name in [origin, *[target for _, target in values]]
    }
    result = {}
    for name in referenced:
        source = previous.get(name, docs.get(name, {}).get("source"))
        if type(source) is not str:
            raise ValueError("RelationOwnerUnavailable")
        result[name] = source
    return result


def expectations(schedule: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Project admitted schedule only; never consume actor revisions or database reads."""
    if schedule != fixture():
        raise ValueError("UnregisteredGraphSchedule")
    sources: dict[str, Any] = {}
    docs: dict[str, Any] = {}
    edges: dict[str, set[tuple[str, str]]] = {}
    owners: dict[str, str] = {}
    result: dict[str, dict[str, Any]] = {}
    for operation in schedule["operations"]:
        for name, version in operation["before"].items():
            if sources.get(name, {}).get("version", 0) != version:
                raise ValueError("ScheduleVersionMismatch")
        if operation["op"] in ("replace", "patch"):
            source = operation["source"]
            if operation["op"] == "replace":
                docs = {
                    name: value
                    for name, value in docs.items()
                    if value["source"] != source
                }
            for item in operation["documents"]:
                if item["id"] in owners and owners[item["id"]] != source:
                    raise ValueError("RetainedOwnerConflict")
                docs[item["id"]] = copy.deepcopy(item)
            sources[source] = {
                "source": source,
                "version": operation["after"][source],
                "provenance": copy.deepcopy(operation["provenance"]),
            }
        else:
            pairs = [(operation["from"], operation["to"])]
            if operation["kind"] == "contradicts":
                pairs.append((operation["to"], operation["from"]))
            for origin, target in pairs:
                values = edges.setdefault(origin, set())
                edge = (operation["kind"], target)
                if operation["present"]:
                    values.add(edge)
                else:
                    values.remove(edge)
            edges = {name: values for name, values in edges.items() if values}
            owners = relation_owners(edges, owners, docs)
            for name, version in operation["after"].items():
                sources[name]["version"] = version
        if "snapshot" in operation:
            state = {
                "domain": DOMAIN,
                "sources": sorted(
                    copy.deepcopy(list(sources.values())),
                    key=lambda value: value["source"],
                ),
                "documents": sorted(
                    copy.deepcopy(list(docs.values())), key=lambda value: value["id"]
                ),
                "edges": {
                    name: [
                        [kind, target]
                        for kind, target in sorted(
                            values,
                            key=lambda value: (
                                (
                                    "requires",
                                    "contradicts",
                                    "supports",
                                    "related",
                                ).index(value[0]),
                                value[1],
                            ),
                        )
                    ]
                    for name, values in sorted(edges.items())
                },
                "edge_owners": dict(sorted(owners.items())),
            }
            expected = {
                "schema": "cigar.store-state-expectation.v1",
                "profile": "permanent-evidence.v1",
                "state": state,
            }
            expected_projection(expected)
            result[operation["snapshot"]] = expected
    result["restored-closed"] = copy.deepcopy(result["updated"])
    return result
