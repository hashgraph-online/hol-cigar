"""Compact deterministic acceptance recipes; state is derived from inputs, never SDK reads."""

from __future__ import annotations

import json
from typing import Any

COUNTS = (100, 1000, 5000, 10000)
WORKLOADS = ("small-source", "one-percent")
PHASES = ("steady", "maintenance", "pressure")


def encoded(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode()


def recipe(count: int, workload: str) -> dict[str, Any]:
    if (
        type(count) is not int
        or count not in COUNTS
        or type(workload) is not str
        or workload not in WORKLOADS
    ):
        raise ValueError("AcceptanceFixtureMatrixRequired")
    small = 20
    width = 1 if workload == "small-source" else count // 100
    source = "small" if workload == "small-source" else "corpus"
    return {
        "schema": "cigar.acceptance-recipe.v1",
        "documents": count,
        "workload": workload,
        "small_documents": small,
        "target_source": source,
        "delta_width": width,
        "updates": 38,
        "seed_versions": {"small": 4, "corpus": 2},
        "edges": {
            "doc-00000": [["requires", "doc-00020"], ["contradicts", "doc-00021"]],
            "doc-00001": [["supports", "doc-00020"]],
            "doc-00021": [["contradicts", "doc-00000"]],
        },
        "edge_owners": {
            "doc-00000": "small",
            "doc-00001": "small",
            "doc-00020": "corpus",
            "doc-00021": "corpus",
        },
    }


def corpus(value: dict[str, Any]) -> list[dict[str, Any]]:
    admitted = recipe(value["documents"], value["workload"])
    if encoded(value) != encoded(admitted):
        raise ValueError("CanonicalRecipeRequired")
    return [
        {
            "id": f"doc-{index:05d}",
            "source": "small" if index < 20 else "corpus",
            "text": f"Evidence {index:05d} Ω\r\nline two\r\n",
            "start_line": 1,
        }
        for index in range(value["documents"])
    ]


def intents(value: dict[str, Any]) -> list[dict[str, Any]]:
    corpus(value)
    first = 2 if value["target_source"] == "small" else 22
    nodes = [f"doc-{index:05d}" for index in range(first, first + value["delta_width"])]
    before = value["seed_versions"][value["target_source"]]
    return [
        {
            "index": index,
            "phase": "warmup" if index < 2 else PHASES[(index - 2) // 12],
            "source": value["target_source"],
            "before": before + index,
            "after": before + index + 1,
            "nodes": nodes,
            "body_revision": index + 1,
            "upstream": f"update-{index:02d}",
            "removed": [],
        }
        for index in range(38)
    ]


def normalize_intents(
    value: dict[str, Any], observed: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if type(observed) is not list or encoded(observed) != encoded(intents(value)):
        raise ValueError("CanonicalIntentScheduleRequired")
    return observed


def expected_state(value: dict[str, Any], domain: str, applied: int) -> dict[str, Any]:
    if (
        type(domain) is not str
        or not domain.startswith("durable-acceptance-")
        or len(domain) > 96
    ):
        raise ValueError("SyntheticAcceptanceDomainRequired")
    if type(applied) is not int or not 0 <= applied <= 38:
        raise ValueError("ExpectationIndexRequired")
    documents = {doc["id"]: doc for doc in corpus(value)}
    versions = dict(value["seed_versions"])
    upstream = {"small": "small-seed", "corpus": "corpus-seed"}
    for intent in intents(value)[:applied]:
        versions[intent["source"]] = intent["after"]
        upstream[intent["source"]] = intent["upstream"]
        for node in intent["nodes"]:
            doc = dict(documents[node])
            doc["text"] = (
                f"Updated {node} revision {intent['body_revision']} café\r\nline two\r\n"
            )
            documents[node] = doc
    sources = [
        {
            "source": source,
            "version": versions[source],
            "provenance": {
                "authority": domain,
                "upstream_revision": upstream[source],
                "observed_at_ms": 1,
                "valid_until_ms": None,
                "origin": "host",
                "derived_from": [],
            },
        }
        for source in sorted(versions)
    ]
    return {
        "schema": "cigar.store-state-expectation.v1",
        "profile": "permanent-evidence.v1",
        "state": {
            "domain": domain,
            "sources": sources,
            "documents": [documents[node] for node in sorted(documents)],
            "edges": value["edges"],
            "edge_owners": value["edge_owners"],
        },
    }
