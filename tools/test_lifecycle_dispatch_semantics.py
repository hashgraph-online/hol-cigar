"""Independent public-API checks: shutdown cannot erase a decoded worker outcome."""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker


@pytest.mark.parametrize("refused", [False, True], ids=["completion", "refusal"])
def test_decoded_outcome_survives_host_shutdown(refused: bool) -> None:
    broker = LocalContextBroker("root-lifecycle-outcome", worker_path=os.environ.get("CIGAR_TEST_WORKER"))
    epoch = broker.capabilities()["epoch"]
    decode = broker._decode_reply
    decoded = 0

    def close_after_decode(reply, request_id):
        nonlocal decoded
        try:
            return decode(reply, request_id)
        finally:
            decoded += 1
            # This boundary is after receiving and decoding the actual native
            # reply, before the public caller observes its outcome.
            broker.close()

    try:
        with patch.object(broker, "_decode_reply", side_effect=close_after_decode):
            if refused:
                with pytest.raises(LocalBrokerError) as caught:
                    broker.replace_source(
                        "docs",
                        {"epoch": epoch, "version": "999"},
                        [],
                        {
                            "authority": "root-fixture",
                            "upstream_revision": "one",
                            "observed_at_ms": 1,
                            "valid_until_ms": None,
                            "origin": "host",
                            "derived_from": [],
                        },
                    )
                assert caught.value.code == "Conflict"
                assert caught.value.dispatched is True
            else:
                assert broker.source_revision("docs") == {"epoch": epoch, "version": "0"}
        assert decoded == 1
        assert broker.cleanup_complete
        with pytest.raises(LocalBrokerError) as closed:
            broker.source_revision("docs")
        assert closed.value.code == "Closed"
        assert closed.value.dispatched is False
        assert decoded == 1
    finally:
        broker.close()
