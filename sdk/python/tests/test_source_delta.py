import os

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker


def test_negotiated_source_delta_preserves_untouched_evidence_and_atomic_cas(tmp_path):
    worker = os.environ.get("CIGAR_TEST_WORKER")
    provenance = {
        "authority": "host",
        "upstream_revision": "one",
        "observed_at_ms": 1,
        "valid_until_ms": None,
        "origin": "host",
        "derived_from": [],
    }
    with LocalContextBroker("delta", worker_path=worker) as probe:
        if "source_delta.v1" not in probe.capabilities()["capabilities"]:
            expected = probe.source_revision("docs")
            with pytest.raises(LocalBrokerError, match="IncompatibleWorker") as failure:
                probe.patch_source("docs", expected, [], [], provenance)
            assert failure.value.dispatched is False
            assert probe.source_revision("docs") == expected
            return
    storage = {"directory": str(tmp_path / "store"), "create_directory": True}
    with LocalContextBroker("delta", worker_path=worker, storage=storage, storage_mode="sqlite-rows.v1") as broker:
        broker.replace_source(
            "docs",
            broker.source_revision("docs"),
            [{"id": "a", "source": "docs", "text": "one"}, {"id": "b", "source": "docs", "text": "two"}],
            provenance,
        )
        expected = broker.source_revision("docs")
        receipt = broker.patch_source(
            "docs", expected, [{"id": "c", "source": "docs", "text": "three"}], ["a"], provenance
        )
        assert (receipt["inserted"], receipt["removed"]) == (1, 1)
        assert broker.storage_diagnostics()["last_commit"]["document_rows_updated"] == 2
        with pytest.raises(LocalBrokerError, match="Conflict"):
            broker.patch_source("docs", expected, [], ["b"], provenance)
        with pytest.raises(LocalBrokerError, match="InvalidInput"):
            broker.patch_source("docs", receipt["revision"], [], ["missing"], provenance)
        assert broker.source_revision("docs") == receipt["revision"]
    with LocalContextBroker("delta", worker_path=worker, storage=storage, storage_mode="sqlite-rows.v1") as restored:
        fresh = restored.source_revision("docs")
        assert fresh["version"] == receipt["revision"]["version"]
        assert fresh["epoch"] != receipt["revision"]["epoch"]
