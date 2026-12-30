import os

import pytest

from cigar_sdk import LocalContextError, LocalContextGraph


def test_local_graph_and_scoped_view_require_ranked_capability():
    with LocalContextGraph("ranked-local", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as graph:
        request = {
            "query": "query",
            "semantic_candidates": ["first", "second"],
            "selection_policy": "ranked",
            "max_blocks": 1,
        }
        if "selection_policy.ranked.v1" not in graph.capabilities()["features"]:
            with pytest.raises(LocalContextError, match="IncompatibleWorker"):
                graph.compile(request)
            with pytest.raises(LocalContextError, match="IncompatibleWorker"):
                graph.preflight_budget(request, {"model_allowance": 4096})
            old_snapshot = graph.compile({"query": "query"})["snapshot"]
            with pytest.raises(LocalContextError, match="IncompatibleWorker"):
                graph.explain_ranked(request, old_snapshot)
            return
        graph.upsert({"id": "first", "source": "docs", "text": "Ordered unmatched evidence."})
        graph.upsert({"id": "second", "source": "docs", "text": "query"})
        snapshot = graph.compile(request)["snapshot"]
        assert snapshot["blocks"][0]["citations"][0]["node_id"] == "first"
        assert graph.explain_ranked(request, snapshot)["candidates"] == [
            {"root_id": "first", "disposition": "selected"},
            {"root_id": "second", "disposition": "budget"},
        ]
        required = {**request, "required": ["first"]}
        report = graph.preflight_budget(required, {"model_allowance": 4096, "answer_reserve": 100})
        assert report["required_fits"] and report["minimum_model_allowance"] == report["required_closure_tokens"] + 100
        view = graph.create_view({"id": "agent", "allowed_sources": ["docs"], "policy_revision": "one"})
        context = view.compile(request)["context"]
        assert view.explain(context)["steps"][0]["root_id"] == "first"
        assert view.explain_ranked(context)["candidates"] == graph.explain_ranked(request, snapshot)["candidates"]
        assert (
            view.preflight_budget(required, {"model_allowance": 4096})["required_closure_tokens"]
            == report["required_closure_tokens"]
        )
        graph.upsert({"id": "PRIVATE_ID", "source": "private", "text": "SECRET hidden evidence"})
        assert view.explain_ranked(context)["candidates"][0]["root_id"] == "first"
        for unavailable in ["PRIVATE_ID", "unknown"]:
            with pytest.raises(LocalContextError, match="RequiredUnavailable"):
                view.preflight_budget({**request, "required": [unavailable]}, {"model_allowance": 4096})
        graph.upsert({"id": "second", "source": "docs", "text": "changed readable but unselected source"})
        with pytest.raises(LocalContextError, match="BaseMismatch"):
            view.explain_ranked(context)
