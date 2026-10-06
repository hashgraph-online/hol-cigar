import json
import os

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker, LocalContextClient


@pytest.mark.parametrize("durable", [False, True])
def test_storage_phase_diagnostics_are_negotiated_bounded_and_content_free(tmp_path, durable):
    storage = {"directory": str(tmp_path / "store"), "create_directory": True} if durable else None
    with LocalContextBroker(
        "diagnostic-domain", worker_path=os.environ.get("CIGAR_TEST_WORKER"), storage=storage
    ) as broker:
        if "storage_diagnostics.v1" not in broker.capabilities()["capabilities"]:
            with pytest.raises(LocalBrokerError, match="IncompatibleWorker"):
                broker.storage_diagnostics()
            return
        client = LocalContextClient(
            broker.grant({"id": "diag", "allowed_sources": ["private-source"], "policy_revision": "one"})
        )
        assert not hasattr(client, "storage_diagnostics")
        broker.replace_source(
            "private-source",
            broker.source_revision("private-source"),
            [{"id": "private-node", "source": "private-source", "text": "PRIVATE_CONTENT_CANARY"}],
            {
                "authority": "private-authority",
                "upstream_revision": "one",
                "observed_at_ms": 1,
                "valid_until_ms": None,
                "origin": "host",
                "derived_from": [],
            },
        )
        report = broker.storage_diagnostics()
        assert set(report) == {"schema", "mode", "mutation_and_index_us", "last_commit"}
        assert report["schema"] == "cigar.storage-diagnostics.v1"
        assert report["mode"] == ("sqlite-checkpoint.v1" if durable else "memory")
        assert 0 <= report["mutation_and_index_us"] <= 9_007_199_254_740_991
        if durable:
            commit = report["last_commit"]
            assert set(commit) == {
                "checkpoint_capture_us",
                "checkpoint_encode_us",
                "checkpoint_hash_us",
                "sqlite_statements_us",
                "durable_commit_us",
                "checkpoint_bytes",
                "receipt_bytes",
                "total_commit_path_us",
                "unattributed_us",
            }
            assert all(type(value) is int and 0 <= value <= 9_007_199_254_740_991 for value in commit.values())
            assert commit["checkpoint_bytes"] > 0 and commit["receipt_bytes"] > 0
        else:
            assert report["last_commit"] is None
        assert "private" not in json.dumps(report).lower()
