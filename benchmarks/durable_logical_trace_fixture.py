"""Fixed nonempty committed-payload trace; expectations never use SDK reads."""

from copy import deepcopy
from typing import Any

DOMAIN = "durable-logical-trace"
LABELS = (
    "initialized",
    "seeded",
    "metadata",
    "edited",
    "deleted",
    "noop",
    "restored-closed",
)
SEQUENCES = (1, 6, 7, 8, 9, 10, 11)


def provenance(upstream: str) -> dict[str, Any]:
    return {
        "authority": DOMAIN,
        "upstream_revision": upstream,
        "observed_at_ms": 1,
        "valid_until_ms": None,
        "origin": "host",
        "derived_from": [],
    }


def document(node: str, source: str, text: str) -> dict[str, Any]:
    return {"id": node, "source": source, "text": text, "start_line": 3}


def fixture() -> dict[str, Any]:
    docs = [
        document("a", "docs", "Primary Ω\r\nline two\r\n"),
        document("b", "docs", "Required β\r\n"),
    ]
    counter = document("c", "notes", "Counter δ\r\n")
    updated = document("a", "docs", "Updated Ω\r\nline two\r\n")
    inserted = document("d", "docs", "Inserted café\r\n")
    return {
        "domain": DOMAIN,
        "docs": docs,
        "counter": counter,
        "updated": updated,
        "inserted": inserted,
        "edges": [
            {
                "from": "a",
                "to": "b",
                "kind": "requires",
                "expected": {"docs": "1"},
                "resulting": {"docs": "2"},
            },
            {
                "from": "b",
                "to": "a",
                "kind": "supports",
                "expected": {"docs": "2"},
                "resulting": {"docs": "3"},
            },
            {
                "from": "a",
                "to": "c",
                "kind": "contradicts",
                "expected": {"docs": "3", "notes": "1"},
                "resulting": {"docs": "4", "notes": "2"},
            },
        ],
        "updates": [
            {
                "label": "metadata",
                "before": "4",
                "reference_after": "5",
                "candidate_after": "5",
                "upserts": [],
                "removed": [],
                "upstream": "docs-metadata",
            },
            {
                "label": "edited",
                "before": "5",
                "reference_after": "6",
                "candidate_after": "6",
                "upserts": [updated, inserted],
                "removed": [],
                "upstream": "docs-edit",
            },
            {
                "label": "deleted",
                "before": "6",
                "reference_after": "7",
                "candidate_after": "7",
                "upserts": [],
                "removed": ["b"],
                "upstream": "docs-delete",
            },
            {
                "label": "noop",
                "before": "7",
                "reference_after": "7",
                "candidate_after": "7",
                "upserts": [updated],
                "removed": [],
                "upstream": "docs-delete",
            },
        ],
    }


def expectations(variant: str) -> dict[str, dict[str, Any]]:
    if variant not in ("reference", "candidate"):
        raise ValueError("UnsupportedTraceVariant")
    f = fixture()
    empty: dict[str, Any] = {
        "domain": DOMAIN,
        "sources": [],
        "documents": [],
        "edges": {},
        "edge_owners": {},
    }
    states: dict[str, dict[str, Any]] = {"initialized": deepcopy(empty)}
    current = deepcopy(empty)
    current.update(
        sources=[
            {"source": "docs", "version": 4, "provenance": provenance("docs-seed")},
            {"source": "notes", "version": 2, "provenance": provenance("notes-seed")},
        ],
        documents=[*f["docs"], f["counter"]],
        edges={
            "a": [["requires", "b"], ["contradicts", "c"]],
            "b": [["supports", "a"]],
            "c": [["contradicts", "a"]],
        },
        edge_owners={"a": "docs", "b": "docs", "c": "notes"},
    )
    states["seeded"] = deepcopy(current)
    for update in f["updates"]:
        current["sources"][0] = {
            "source": "docs",
            "version": int(update[variant + "_after"]),
            "provenance": provenance(update["upstream"]),
        }
        docs = {item["id"]: item for item in current["documents"]}
        for node in update["removed"]:
            del docs[node]
        docs.update({item["id"]: item for item in update["upserts"]})
        current["documents"] = [docs[node] for node in sorted(docs)]
        states[update["label"]] = deepcopy(current)
    states["restored-closed"] = deepcopy(current)
    return {
        label: {
            "schema": "cigar.store-state-expectation.v1",
            "profile": "permanent-evidence.v1",
            "state": states[label],
        }
        for label in LABELS
    }
