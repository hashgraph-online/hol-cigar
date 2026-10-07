"""Independent full-text rendering/citation checks, without an SDK or labels.

An externally bound ordinary-token counter is required for a token-qualified
observation. Source fixtures may inject a counter but establish no BPE parity.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable

from retrieval_producer_protocol import authorized, closed, hard_closure, require


def compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def document_digest(document: dict[str, Any]) -> str:
    ordered = {key: document[key] for key in ("id", "source", "text", "start_line")}
    return hashlib.sha256(b"cigar.document.v1\0" + compact(ordered).encode("utf-8")).hexdigest()


def rust_line_count(text: str) -> int:
    # str::lines includes a final nonempty line, excludes the final terminator,
    # and treats a CR as a terminator component only immediately before LF.
    return len(text.split("\n")) - int(text.endswith("\n")) if text else 0


def verify_result(workload: dict[str, Any], task: dict[str, Any], result: Any, budget: int,
                  counter: Callable[[str], int] | None = None) -> dict[str, Any]:
    closed(result, {"snapshot", "rendered"})
    snapshot = result["snapshot"]
    closed(snapshot, {"id", "domain", "policy_revision", "tokenizer", "graph_revision", "blocks", "stats"})
    require(type(snapshot["blocks"]) is list and type(snapshot["graph_revision"]) is int
            and 0 <= snapshot["graph_revision"] < 2**64
            and all(type(snapshot[key]) is str for key in ("id", "domain", "policy_revision", "tokenizer")),
            "SnapshotBlocksRequired")
    stat_keys = ("documents", "lexical_matches", "candidates", "selected_blocks", "selected_sources",
                 "query_terms", "covered_terms", "rendered_tokens", "available_tokens", "unavailable_roots",
                 "limit_rejected_roots", "budget_rejected_roots")
    stats = closed(snapshot["stats"], set(stat_keys))
    require(all(type(stats[key]) is int and 0 <= stats[key] < 2**53 for key in stat_keys), "PlainSelectionCounts")
    documents = {document["id"]: document for document in authorized(workload, task)}
    selected: set[str] = set()
    rendered_blocks: list[str] = []
    physical_texts: set[str] = set()
    native_blocks = []
    for block in snapshot["blocks"]:
        closed(block, {"text", "citations"})
        require(type(block["text"]) is str and type(block["citations"]) is list
                and bool(block["citations"]), "FullEvidenceBlockRequired")
        require(block["text"] not in physical_texts, "UniquePhysicalBlocksRequired")
        physical_texts.add(block["text"])
        sources = []
        citation_keys = []
        native_citations = []
        for citation in block["citations"]:
            closed(citation, {"node_id", "source", "document_digest", "start_line", "end_line"})
            document = documents.get(citation["node_id"])
            if document is None:
                raise ValueError("DeniedCitation")
            require(type(citation["start_line"]) is int and type(citation["end_line"]) is int,
                    "PlainCitationLineIntegersRequired")
            end = document["start_line"] + max(1, rust_line_count(document["text"])) - 1
            require(citation == {"node_id": document["id"], "source": document["source"],
                                  "document_digest": document_digest(document),
                                  "start_line": document["start_line"], "end_line": end}
                    and block["text"] == document["text"], "OriginalFullCitationRequired")
            selected.add(document["id"])
            sources.append([citation[key] for key in ("node_id", "source", "start_line", "end_line")])
            citation_keys.append(tuple(citation[key] for key in
                                      ("node_id", "source", "document_digest", "start_line", "end_line")))
            native_citations.append({key: citation[key] for key in
                                     ("node_id", "source", "document_digest", "start_line", "end_line")})
        require(citation_keys == sorted(set(citation_keys)), "SortedUniqueCitationsRequired")
        native_blocks.append({"text": block["text"], "citations": native_citations})
        rendered_blocks.append(compact({"sources": sources, "text": block["text"]}))
    rendered = "\n".join(rendered_blocks)
    require(type(result["rendered"]) is str and result["rendered"] == rendered, "ExactRenderedBytesRequired")
    require(stats["selected_blocks"] == len(native_blocks)
            and stats["selected_sources"] == len(selected),
            "SelectedCountsMismatch")
    commitment = [snapshot[key] for key in ("domain", "policy_revision", "tokenizer", "graph_revision")]
    commitment.extend([native_blocks, {key: stats[key] for key in stat_keys}])
    require(snapshot["id"] == hashlib.sha256(b"cigar.context-snapshot.v1\0"
                                             + compact(commitment).encode("utf-8")).hexdigest(),
            "SnapshotCommitmentMismatch")
    required = set(hard_closure(workload, task, task["required_ids"]))
    require(required <= selected and set(hard_closure(workload, task, sorted(selected))) == selected,
            "SelectedHardClosureRequired")
    tokens = None if counter is None else counter(rendered)
    if counter is not None:
        require(type(tokens) is int and 0 <= tokens <= budget, "IndependentOrdinaryTokenBudget")
        require(stats["rendered_tokens"] == tokens,
                "ReportedTokenCountMismatch")
    return {"selected_ids": sorted(selected), "rendered_sha256": hashlib.sha256(rendered.encode()).hexdigest(),
            "independent_rendered_tokens": tokens, "token_counter_qualified": False,
            "external_counter_supplied": counter is not None, "release_qualified": False}
