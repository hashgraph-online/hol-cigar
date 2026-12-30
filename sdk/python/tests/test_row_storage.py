import os

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker, LocalContextClient


def test_row_storage_restores_evidence_and_rejects_previous_authority(tmp_path):
    worker = os.environ.get("CIGAR_TEST_WORKER")
    storage = {"directory": str(tmp_path / "store"), "create_directory": True}
    with LocalContextBroker("row-sdk", worker_path=worker) as probe:
        supported = "storage.sqlite-rows.v1" in probe.capabilities()["capabilities"]
    if not supported:
        with pytest.raises(LocalBrokerError):
            LocalContextBroker("row-sdk", worker_path=worker, storage=storage, storage_mode="sqlite-rows.v1")
        assert not (tmp_path / "store").exists()
        return
    with LocalContextBroker("row-sdk", worker_path=worker, storage=storage, storage_mode="sqlite-rows.v1") as broker:
        assert broker.capabilities()["storage"]["mode"] == "sqlite-rows.v1"
        broker.replace_source(
            "docs",
            broker.source_revision("docs"),
            [{"id": "a", "source": "docs", "text": "Private row evidence."}],
            {
                "authority": "host",
                "upstream_revision": "one",
                "observed_at_ms": 1,
                "valid_until_ms": None,
                "origin": "host",
                "derived_from": [],
            },
        )
        revision = broker.source_revision("docs")
        connection = broker.grant({"id": "agent", "allowed_sources": ["docs"], "policy_revision": "one"})
        context = LocalContextClient(connection).compile({"query": "evidence"})
        commit = broker.storage_diagnostics()["last_commit"]
        assert commit["source_rows_updated"] == 1 and commit["application_bytes"] > 0
    with LocalContextBroker("row-sdk", worker_path=worker, storage=storage, storage_mode="sqlite-rows.v1") as restored:
        assert restored.capabilities()["storage"]["restored"] is True
        fresh = restored.source_revision("docs")
        assert fresh["version"] == revision["version"] and fresh["epoch"] != revision["epoch"]
        client = LocalContextClient(
            restored.grant({"id": "agent", "allowed_sources": ["docs"], "policy_revision": "one"})
        )
        assert "Private row evidence." in client.compile({"query": "evidence"})["rendered"]
        with pytest.raises(LocalBrokerError):
            client.revalidate(context["ticket"])
        with pytest.raises(LocalBrokerError):
            restored.replace_source(
                "docs",
                revision,
                [],
                {
                    "authority": "host",
                    "upstream_revision": "two",
                    "observed_at_ms": 1,
                    "valid_until_ms": None,
                    "origin": "host",
                    "derived_from": [],
                },
            )
    with pytest.raises(LocalBrokerError):
        LocalContextBroker("row-sdk", worker_path=worker, storage=storage)


def test_row_mode_has_no_memory_fallback():
    with pytest.raises(LocalBrokerError, match="InvalidInput"):
        LocalContextBroker("rows", storage_mode="sqlite-rows.v1")
