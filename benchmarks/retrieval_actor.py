"""Actual public-graph retrieval calls; label-blind, one primary cell attempt.

Transport construction belongs to the registered isolated entrypoint. The
injectable graph seam exists for bounded source contracts, not qualification.
"""

from __future__ import annotations

import time
import sys
from pathlib import Path
from typing import Any, Callable, cast

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from retrieval_producer_protocol import BOUNDS, METHODS, REQUEST_SETTINGS, authorized, hard_closure, lexical_rank, require


def selected_ids(result: dict[str, Any]) -> list[str]:
    return sorted({citation["node_id"] for block in result["snapshot"]["blocks"]
                   for citation in block["citations"]})


def compile_cell(graph: Any, workload: dict[str, Any], task: dict[str, Any],
                 method: str, budget: int, journal: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    """Keep every flat trial; skip overflowing optional roots, never required ones.

    The flat treatment uses only the released graph's renderer/required closure.
    No candidate selection policy participates in its ranking or packing.
    """
    require(method in METHODS, "RegisteredMethodRequired")
    documents = authorized(workload, task)
    start = time.monotonic_ns()
    ranking = lexical_rank(documents, task["query"]) if method != METHODS[0] else []
    rank_end = time.monotonic_ns()
    base = {**REQUEST_SETTINGS, "query": task["query"], "max_tokens": budget,
            "required": task["required_ids"], "allowed": task["authorized_ids"],
            }
    trials: list[dict[str, Any]] = []

    def compile_request(request: dict[str, Any]) -> dict[str, Any]:
        started = time.monotonic_ns()
        try:
            result = graph.compile(request)
        except Exception as error:
            code = getattr(error, "code", None)
            row = {"started_ns": str(started), "finished_ns": str(time.monotonic_ns()),
                   "status": "error", "error_class": type(error).__name__,
                   "error_code": code if type(code) is str else None, "request": request}
            trials.append({key: value for key, value in row.items() if key != "request"})
            journal({"stage": "compile-return", **row})
            raise
        row = {"started_ns": str(started), "finished_ns": str(time.monotonic_ns()),
               "status": "ok", "error_class": None, "error_code": None,
               "request": request, "result": result}
        trials.append({key: value for key, value in row.items() if key not in {"request", "result"}})
        journal({"stage": "compile-return", **row})
        return cast(dict[str, Any], result)

    if method == "flat-lexical":
        roots = list(task["required_ids"])
        # A fixed query permits a valid empty control without selecting lexical
        # evidence: an empty allowed scope prevents all candidates.
        result = compile_request({**base, "query": "" if roots else "empty-control",
                                  "required": roots, "allowed": task["authorized_ids"] if roots else []})
        closure = hard_closure(workload, task, roots)
        require(selected_ids(result) == closure, "FlatRendererClosureMismatch")
        for candidate in ranking:
            if candidate in closure:
                continue
            trial_roots = [*roots, candidate]
            try:
                trial = compile_request({**base, "query": "", "required": trial_roots})
            except Exception as error:
                if getattr(error, "code", None) in {"BudgetUnsatisfiable", "RequiredUnavailable"}:
                    continue
                raise
            trial_closure = hard_closure(workload, task, trial_roots)
            require(selected_ids(trial) == trial_closure, "FlatRendererClosureMismatch")
            roots, closure, result = trial_roots, trial_closure, trial
    else:
        request = dict(base)
        if method != METHODS[0]:
            request["semantic_candidates"] = ranking
        if method == "candidate-015-ranked":
            request["selection_policy"] = "ranked"
        result = compile_request(request)
    return {"method": method, "budget": budget, "task": task["id"], "ranking": ranking,
            "ranking_started_ns": str(start), "ranking_finished_ns": str(rank_end),
            "trials": trials, "result": result, "selected_ids": selected_ids(result),
            "exact_external_token_check": "pending", "release_qualified": False}


def ingest_task(graph: Any, workload: dict[str, Any], task: dict[str, Any],
                journal: Callable[[dict[str, Any]], None]) -> None:
    """Fresh graph receives authorized documents only, before indexing/ranking."""
    documents = authorized(workload, task)
    for source in sorted({document["source"] for document in documents}):
        started = time.monotonic_ns()
        result = graph.replace_source(source, [document for document in documents if document["source"] == source])
        journal({"stage": "ingest-return", "source": source, "started_ns": str(started),
                 "finished_ns": str(time.monotonic_ns()), "result": result})
    allowed = set(task["authorized_ids"])
    placeholders = sorted({edge[key] for edge in workload["edges"] for key in ("from", "to")
                           if edge[key] not in allowed})
    for node_id in placeholders:
        result = graph.upsert({"id": node_id, "source": "denied-placeholder", "text": "inert", "start_line": 1})
        journal({"stage": "placeholder-return", "node_id": node_id, "result": result})
    for edge in workload["edges"]:
        result = graph.link(edge["from"], edge["to"], edge["kind"])
        journal({"stage": "link-return", "edge": edge, "result": result})
    for node_id in placeholders:
        result = graph.remove(node_id)
        require(result is True, "PlaceholderRemovalRequired")
        journal({"stage": "placeholder-removed", "node_id": node_id, "result": result})


def main() -> None:
    # Imports of installed SDK bytes happen only after parent and child closed
    # registration admission. No label inventory is an entrypoint parameter.
    from retrieval_producer import admit_cell
    from retrieval_producer_protocol import decode, encoded

    payload = sys.stdin.buffer.read(16385)
    require(len(payload) <= 16384, "ActorEnvelopeBound")
    admitted = admit_cell(decode(payload))
    sys.path.insert(0, str(Path(admitted["sdk_module"]).parent.parent))
    import cigar_sdk
    from cigar_sdk import LocalContextGraph
    require(Path(cigar_sdk.__file__).resolve() == Path(admitted["sdk_module"]), "SdkModuleOriginDrift")

    workload, task = admitted["workload"], admitted["task"]
    stream = (Path(admitted["output"]) / "events.jsonl").open("xb")
    graph = None
    primary = None
    cleanup = None
    observation = None
    journal_bytes = 0
    def journal(row: dict[str, Any]) -> None:
        nonlocal journal_bytes
        body = encoded(row)
        require(len(body) <= BOUNDS["event_row_bytes"]
                and journal_bytes + len(body) <= BOUNDS["event_journal_bytes"], "EventJournalBound")
        stream.write(body)
        journal_bytes += len(body)
        stream.flush()
    try:
        started = time.monotonic_ns()
        graph = LocalContextGraph("retrieval-study", worker_path=admitted["worker"], timeout=30,
                                  limits=admitted["graph_limits"])
        journal({"stage": "created", "started_ns": str(started),
                 "finished_ns": str(time.monotonic_ns()), "worker_pid": graph._process.pid})
        if admitted["method"] == "candidate-015-ranked":
            capabilities = graph.capabilities()
            journal({"stage": "capabilities", "result": capabilities})
            require("selection_policy.ranked.v1" in capabilities["features"], "RankedCapabilityRequired")
        ingest_task(graph, workload, task, journal)
        observation = compile_cell(graph, workload, task, admitted["method"], admitted["budget"], journal)
    except Exception as error:
        primary = {"class": type(error).__name__, "code": getattr(error, "code", None)}
    finally:
        if graph is not None:
            try:
                graph.close()
            except Exception as error:
                cleanup = {"class": type(error).__name__}
        stream.close()
    sys.stdout.buffer.write(encoded({"schema": "cigar.retrieval-cell.v1", "observation": observation,
                                    "primary_error": primary, "cleanup_error": cleanup,
                                    "release_qualified": False}))
    if primary is not None or cleanup is not None:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
