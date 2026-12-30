"""Label-blind retrieval inputs and independent hard-closure control.

These inputs describe host-authorized work, not an annotation oracle or an
authentication assertion. No SDK is imported by this module.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from typing import Any, cast

METHODS = ("released-014-default", "released-014-hook", "candidate-015-ranked", "flat-lexical")
BASELINE_METHODS = ("released-014-default", "released-014-hook", "flat-lexical")
BUDGETS = (512, 2048, 4096)
DOMAINS = ("scientific", "code", "business")
SCHEMA = "cigar.retrieval-workload.v1"
MAX_BYTES = 64 * 1024 * 1024
REQUEST_SETTINGS = {"reserve_tokens": 0, "max_candidates": 4096, "max_blocks": 4096,
                    "graph_depth": 2, "evidence_per_term": 1, "excerpt_mode": "full",
                    "policy_revision": "retrieval-study-v1"}
BOUNDS = {"event_row_bytes": 8 * 1024**2, "event_journal_bytes": 256 * 1024**2,
          "actor_stdout_bytes": 16 * 1024**2, "actor_stderr_bytes": 1024**2,
          "cell_timeout_seconds": 300}
GRAPH_LIMITS = {"max_documents": 8192, "max_document_bytes": 1024**2,
                "max_total_bytes": 64 * 1024**2, "max_edges": 65536,
                "max_edges_per_document": 4096, "cache_entries": 1, "cache_text_bytes": 4 * 1024**2}


def require(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def encoded(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def closed(value: Any, keys: set[str]) -> dict[str, Any]:
    require(type(value) is dict and set(value) == keys, "ClosedLabelBlindRecordRequired")
    return cast(dict[str, Any], value)


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, "DuplicateJsonKey")
        result[key] = value
    return result


def decode(body: bytes) -> Any:
    require(len(body) <= MAX_BYTES, "WorkloadBound")
    return json.loads(body, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("FiniteJsonRequired")))


def identifier(value: Any) -> bool:
    return type(value) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,95}", value) is not None


def validate_workload(value: Any) -> dict[str, Any]:
    workload = closed(value, {"schema", "documents", "edges", "tasks"})
    require(workload["schema"] == SCHEMA, "WorkloadSchema")
    documents = workload["documents"]
    require(type(documents) is list and 0 < len(documents) <= 8192, "DocumentInventoryBound")
    ids: set[str] = set()
    for document in documents:
        closed(document, {"id", "source", "text", "start_line"})
        require(identifier(document["id"]) and identifier(document["source"])
                and document["id"] not in ids, "DocumentIdentity")
        require(type(document["text"]) is str and 0 < len(document["text"].encode("utf-8")) <= 1024**2
                and type(document["start_line"]) is int and 1 <= document["start_line"] <= 2**32 - 1,
                "OriginalDocumentRequired")
        ids.add(document["id"])
    edges = workload["edges"]
    require(type(edges) is list and len(edges) <= 65536, "EdgeInventoryBound")
    seen: set[tuple[str, str, str]] = set()
    for edge in edges:
        closed(edge, {"from", "to", "kind"})
        key = (edge["from"], edge["to"], edge["kind"])
        require(edge["from"] in ids and edge["to"] in ids and edge["from"] != edge["to"]
                and edge["kind"] in {"requires", "contradicts", "supports", "related"}
                and key not in seen, "GraphEdgeRequired")
        seen.add(key)
    tasks = workload["tasks"]
    require(type(tasks) is list and 0 < len(tasks) <= 4096, "TaskInventoryBound")
    task_ids: set[str] = set()
    for task in tasks:
        closed(task, {"id", "domain", "query", "authorized_ids", "required_ids"})
        require(identifier(task["id"]) and task["id"] not in task_ids
                and task["domain"] in DOMAINS and type(task["query"]) is str
                and len(task["query"].encode("utf-8")) <= 8192, "LabelBlindTaskRequired")
        for name in ("authorized_ids", "required_ids"):
            values = task[name]
            require(type(values) is list and len(values) <= 4096
                    and all(identifier(item) for item in values) and len(values) == len(set(values))
                    and set(values) <= ids, "TaskDocumentInventory")
        require(set(task["required_ids"]) <= set(task["authorized_ids"]), "RequiredScope")
        task_ids.add(task["id"])
    require(len(encoded(workload)) <= MAX_BYTES, "WorkloadBound")
    return cast(dict[str, Any], decode(encoded(workload)))


def authorized(workload: dict[str, Any], task: dict[str, Any]) -> list[dict[str, Any]]:
    allowed = set(task["authorized_ids"])
    return [document for document in workload["documents"] if document["id"] in allowed]


def hard_closure(workload: dict[str, Any], task: dict[str, Any], roots: list[str]) -> list[str]:
    allowed = set(task["authorized_ids"])
    result = set(roots)
    require(result <= allowed, "DeniedControlRoot")
    changed = True
    while changed:
        changed = False
        for edge in workload["edges"]:
            directions = [(edge["from"], edge["to"])] if edge["kind"] == "requires" else (
                [(edge["from"], edge["to"]), (edge["to"], edge["from"])]
                if edge["kind"] == "contradicts" else [])
            for source, destination in directions:
                if source in result:
                    require(destination in allowed, "UnavailableHardDependency")
                    if destination not in result:
                        result.add(destination)
                        changed = True
    return sorted(result)


def lexical_rank(documents: list[dict[str, Any]], query: str) -> list[str]:
    """Registered independent BM25, k1=1.2/b=.75; ASCII terms, ID ties.

    Ranking vocabulary differs from the exact budget tokenizer intentionally.
    Corpus statistics are derived only from the already authorized documents.
    """
    def terms(text: str) -> list[str]:
        return re.findall(r"[a-z0-9_]+", text.lower())
    counts = [Counter(terms(document["text"])) for document in documents]
    lengths = [sum(count.values()) for count in counts]
    mean = sum(lengths) / max(1, len(lengths))
    query_terms = sorted(set(terms(query)))
    frequencies = {term: sum(term in count for count in counts) for term in query_terms}
    scores = []
    for document, count, length in zip(documents, counts, lengths, strict=True):
        score = 0.0
        for term in query_terms:
            frequency = count[term]
            df = frequencies[term]
            inverse = math.log(1 + (len(counts) - df + .5) / (df + .5))
            denominator = frequency + 1.2 * (.25 + .75 * length / (mean or 1))
            score += inverse * frequency * 2.2 / denominator
        if score > 0:
            scores.append((-math.floor(score * 1_000_000_000 + .5), document["id"]))
    return [document_id for _, document_id in sorted(scores)]


def workload_sha256(workload: dict[str, Any]) -> str:
    return hashlib.sha256(encoded(workload)).hexdigest()
