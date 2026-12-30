import os
import time
from types import SimpleNamespace

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker

PROVENANCE = {
    "authority": "host",
    "upstream_revision": "one",
    "observed_at_ms": 1,
    "valid_until_ms": None,
    "origin": "host",
    "derived_from": [],
}


@pytest.mark.parametrize(
    "value",
    [
        {"schema": "cigar.source-delta-receipt.v1", "status": "unknown", "receipt": "private"},
        {"schema": "cigar.source-delta-receipt.v1", "status": "admitted", "receipt": {}},
        {"schema": "wrong", "status": "unknown"},
    ],
)
def test_malformed_proof_is_transport_unknown_without_echo(value):
    identity = {"request_key": "01" * 32, "nonce": "02" * 32, "payload_sha256": "03" * 32}
    fake = SimpleNamespace(_require_delta_receipts=lambda: None, _call=lambda command: value)
    with pytest.raises(LocalBrokerError, match="Transport") as failure:
        LocalContextBroker.source_delta_receipt(fake, identity)
    assert failure.value.dispatched is None and "private" not in str(failure.value)


@pytest.mark.parametrize("mode", ["sqlite-checkpoint.v1", "sqlite-rows.v1", "memory"])
def test_explicit_receipt_reconciles_discarded_ack_without_retry_or_reviving_authority(tmp_path, monkeypatch, mode):
    worker = os.environ.get("CIGAR_TEST_WORKER")
    with LocalContextBroker("receipts", worker_path=worker) as probe:
        if "source_delta_receipts.v1" not in probe.capabilities()["capabilities"]:
            with pytest.raises(LocalBrokerError, match="IncompatibleWorker") as failure:
                probe.prepare_source_delta("docs", probe.source_revision("docs"), [], [], PROVENANCE)
            assert failure.value.dispatched is False
            return
    storage = None if mode == "memory" else {"directory": str(tmp_path / "store"), "create_directory": True}
    with LocalContextBroker(
        "receipts",
        worker_path=worker,
        storage=storage,
        storage_mode="sqlite-checkpoint.v1" if mode == "memory" else mode,
    ) as broker:
        broker.replace_source(
            "docs", broker.source_revision("docs"), [{"id": "a", "source": "docs", "text": "one"}], PROVENANCE
        )
        expected = broker.source_revision("docs")
        documents = [{"id": "a", "source": "docs", "text": "two"}]
        identity = broker.prepare_source_delta("docs", expected, documents, [], PROVENANCE)
        assert broker.source_delta_receipt(identity)["status"] == "unknown"
        with pytest.raises(LocalBrokerError, match="Conflict"):
            broker.patch_source_checked(
                identity, "docs", expected, [{"id": "a", "source": "docs", "text": "substitution"}], [], PROVENANCE
            )
        assert broker.source_revision("docs") == expected
        original = broker._call

        def discard_ack(command):
            result = original(command)
            if command["op"] == "patch_source_checked":
                raise LocalBrokerError("Transport", dispatched=None)
            return result

        monkeypatch.setattr(broker, "_call", discard_ack)
        with pytest.raises(LocalBrokerError, match="Transport") as failure:
            broker.patch_source_checked(identity, "docs", expected, documents, [], PROVENANCE)
        assert failure.value.dispatched is None
        proof = broker.source_delta_receipt(identity)
        assert proof["status"] == "admitted"
        assert int(proof["receipt"]["admitted_revision"]["version"]) == int(expected["version"]) + 1
        assert proof["receipt"]["identity"] == identity
    with LocalContextBroker(
        "receipts",
        worker_path=worker,
        storage=storage,
        storage_mode="sqlite-checkpoint.v1" if mode == "memory" else mode,
    ) as restored:
        recovered = restored.source_delta_receipt(identity)
        assert recovered["status"] == ("unknown" if mode == "memory" else "admitted")
        if mode != "memory":
            assert recovered == proof
            fresh = restored.source_revision("docs")
            assert fresh["epoch"] != proof["receipt"]["admitted_revision"]["epoch"]
            with pytest.raises(LocalBrokerError, match="Conflict"):
                restored.patch_source_checked(identity, "docs", expected, documents, [], PROVENANCE)


def test_receipt_expiry_and_journal_pressure_are_unknown_not_revision_inference(tmp_path):
    worker = os.environ.get("CIGAR_TEST_WORKER")
    with LocalContextBroker("receipts", worker_path=worker) as probe:
        if "source_delta_receipts.v1" not in probe.capabilities()["capabilities"]:
            return
    storage = {"directory": str(tmp_path / "store"), "create_directory": True, "max_journal_records": 2}
    with LocalContextBroker("receipts", worker_path=worker, storage=storage, storage_mode="sqlite-rows.v1") as broker:
        expected = broker.source_revision("docs")
        docs = [{"id": "a", "source": "docs", "text": "one"}]
        identity = broker.prepare_source_delta("docs", expected, docs, [], PROVENANCE)
        broker.patch_source_checked(identity, "docs", expected, docs, [], PROVENANCE, receipt_lifetime_ms=50)
        deadline = time.monotonic() + 1
        while broker.source_delta_receipt(identity)["status"] != "unknown":
            assert time.monotonic() < deadline
            time.sleep(0.01)
        expected = broker.source_revision("docs")
        docs = [{"id": "a", "source": "docs", "text": "two"}]
        identity = broker.prepare_source_delta("docs", expected, docs, [], PROVENANCE)
        broker.patch_source_checked(identity, "docs", expected, docs, [], PROVENANCE)
        assert broker.source_delta_receipt(identity)["status"] == "admitted"
        for text in ("three", "four"):
            broker.replace_source(
                "docs", broker.source_revision("docs"), [{"id": "a", "source": "docs", "text": text}], PROVENANCE
            )
        assert broker.source_delta_receipt(identity)["status"] == "unknown"
