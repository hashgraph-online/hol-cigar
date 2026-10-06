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
            return
        graph.upsert({"id": "first", "source": "docs", "text": "Ordered unmatched evidence."})
        graph.upsert({"id": "second", "source": "docs", "text": "query"})
        assert graph.compile(request)["snapshot"]["blocks"][0]["citations"][0]["node_id"] == "first"
        view = graph.create_view({"id": "agent", "allowed_sources": ["docs"], "policy_revision": "one"})
        context = view.compile(request)["context"]
        assert view.explain(context)["steps"][0]["root_id"] == "first"
