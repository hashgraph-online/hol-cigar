import os

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker, LocalContextClient


def test_ranked_broker_negotiates_and_preserves_legacy_default():
    with LocalContextBroker("ranked-sdk", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        broker.replace_source(
            "docs",
            broker.source_revision("docs"),
            [
                {"id": "first", "source": "docs", "text": "Original ordered evidence with higher cost."},
                {"id": "second", "source": "docs", "text": "query"},
            ],
            {
                "authority": "fixture",
                "upstream_revision": "one",
                "observed_at_ms": 1,
                "valid_until_ms": None,
                "origin": "host",
                "derived_from": [],
            },
        )
        client = LocalContextClient(
            broker.grant({"id": "ranked-agent", "allowed_sources": ["docs"], "policy_revision": "one"})
        )
        request = {"query": "query", "semantic_candidates": ["first", "second"], "max_blocks": 1}
        if "selection_policy.ranked.v1" not in broker.capabilities()["capabilities"]:
            with pytest.raises(LocalBrokerError, match="IncompatibleWorker"):
                client.compile({**request, "selection_policy": "ranked"})
            return
        legacy = client.compile({"query": "query", "max_blocks": 1})
        explicit_legacy = client.compile({"query": "query", "max_blocks": 1, "selection_policy": "legacy"})
        assert explicit_legacy["context"]["snapshot"] == legacy["context"]["snapshot"]
        ranked = client.compile({**request, "selection_policy": "ranked"})
        assert legacy["context"]["snapshot"]["blocks"][0]["citations"][0]["node_id"] == "second"
        assert ranked["context"]["snapshot"]["blocks"][0]["citations"][0]["node_id"] == "first"
        assert client.explain(ranked["ticket"])["steps"][0]["root_id"] == "first"
        report = client.explain_ranked(ranked["ticket"])
        assert report["schema"] == "cigar.ranked-explanation.v1"
        assert report["selection"]["snapshot_id"] == ranked["context"]["snapshot"]["id"]
        assert report["candidates"] == [
            {"root_id": "first", "disposition": "selected"},
            {"root_id": "second", "disposition": "budget"},
        ]
        assert "selection_policy.ranked.v1" in client.capabilities()
        expected = {"docs": client.source_revision("docs")}
        checked = client.compile_ranked_checked({**request, "selection_policy": "ranked"}, expected)
        assert checked["context"]["snapshot"] == ranked["context"]["snapshot"]
        with pytest.raises(LocalBrokerError, match="AccessDenied"):
            client.compile_ranked_checked({**request, "selection_policy": "ranked"}, {})
        mismatched = {"docs": {**expected["docs"], "version": str(int(expected["docs"]["version"]) + 1)}}
        with pytest.raises(LocalBrokerError, match="Conflict"):
            client.compile_ranked_checked({**request, "selection_policy": "ranked"}, mismatched)
        broker.revoke("ranked-agent")
        with pytest.raises(LocalBrokerError, match="Transport") as revoked:
            client.explain_ranked(ranked["ticket"])
        assert revoked.value.dispatched is False
        with pytest.raises(LocalBrokerError):
            client.compile({**request, "selection_policy": "ranked"})
