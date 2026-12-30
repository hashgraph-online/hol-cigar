"""Private aggregate diagnostics and read-only doctor contracts."""

import json
import os
from unittest.mock import patch

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.local_cli import main


def test_pressure_is_content_free_read_only_and_tickets_release():
    with LocalContextBroker("private-domain", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        if "pressure_diagnostics.v1" not in broker.capabilities()["capabilities"]:
            with pytest.raises(LocalBrokerError) as error:
                broker.pressure_diagnostics()
            assert error.value.code == "IncompatibleWorker" and error.value.dispatched is False
            return
        before = broker.source_revision("private-source")
        broker.replace_source(
            "private-source",
            before,
            [{"id": "PRIVATE_ID", "source": "private-source", "text": "SECRET evidence"}],
            {
                "authority": "private-authority",
                "upstream_revision": "private-upstream",
                "observed_at_ms": 1,
                "valid_until_ms": None,
                "origin": "host",
                "derived_from": [],
            },
        )
        revision = broker.source_revision("private-source")
        credential = broker.grant(
            {"id": "private-agent", "allowed_sources": ["private-source"], "policy_revision": "one"}
        )
        client = LocalContextClient(credential)
        assert not hasattr(client, "pressure_diagnostics")
        initial = broker.pressure_diagnostics()
        assert initial["retained"]["tickets"] == 0
        compiled = client.compile({"required": ["PRIVATE_ID"], "max_tokens": 1024})
        report = broker.pressure_diagnostics()
        assert report["schema"] == "cigar.pressure-diagnostics.v1"
        assert set(report) == {"schema", "transport", "queue", "retained"}
        assert set(report["transport"]) == {"connections", "inbound_bytes", "outbound_bytes"}
        assert report["retained"]["tickets"] == 1 and report["retained"]["ticket_bytes"] > 0
        assert len(report["retained"]) == 12 and len(report["queue"]) == 9
        encoded = json.dumps(report)
        for private in (
            "private-source",
            "private-agent",
            "PRIVATE_ID",
            "SECRET",
            "private-authority",
            compiled["ticket"],
        ):
            assert private not in encoded
        assert broker.source_revision("private-source") == revision
        client.revalidate(compiled["ticket"])
        client.forget_ticket(compiled["ticket"])
        after = broker.pressure_diagnostics()
        assert after["retained"]["tickets"] == 0 and after["retained"]["ticket_bytes"] == 0
        assert after["retained"]["source_bytes"] == report["retained"]["source_bytes"]
        with pytest.raises(LocalBrokerError) as denied:
            client._call({"op": "pressure_diagnostics"})
        # Unknown host-only agent opcode closes the socket without an acknowledgement.
        assert denied.value.code == "Transport" and denied.value.dispatched is None
        assert broker.source_revision("private-source") == revision


def test_read_only_doctor_inspects_without_spawning_or_mutating(tmp_path, capsys):
    worker = tmp_path / "trusted-file"
    worker.write_bytes(b"not an executable; read-only availability is not a handshake")
    with patch("subprocess.Popen", side_effect=AssertionError("must not spawn")):
        assert main(["doctor", "--read-only", "--json", "--worker", str(worker)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "cigar.local-diagnostics.v2" and report["status"] == "inspected"
    assert report["mode"] == "read-only"
    assert report["worker_handshake_verified"] is report["compile_verified"] is report["storage_opened"] is False
    assert worker.read_bytes() == b"not an executable; read-only availability is not a handshake"


def test_read_only_doctor_missing_worker_and_invalid_demo(capsys):
    assert main(["doctor", "--read-only", "--json", "--worker", "/cigar-fixture-absent/worker"]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"
    with pytest.raises(SystemExit) as error:
        main(["demo", "--read-only"])
    assert error.value.code == 2
