import os

import pytest

from cigar_sdk import LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient


def test_native_host_declaration_and_unknown_v1_preserve_authority():
    with LocalContextBroker("negotiation", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        connection = broker.grant({"id": "agent", "allowed_sources": ["docs"], "policy_revision": "one"})
        supported = "agent_capabilities.v1" in broker.capabilities()["capabilities"]
        assert connection.agent_capabilities_supported is supported
        assert set(connection.export()) == {"schema", "host", "port", "epoch", "secret"}
        assert connection.export()["schema"] == "cigar.broker-client.v1"
        restored = LocalBrokerConnection.from_config(connection.export_negotiated())
        assert restored.agent_capabilities_supported is supported
        unknown = LocalBrokerConnection.from_config(connection.export())
        assert unknown.agent_capabilities_supported is None
        client = LocalContextClient(restored)
        if supported:
            assert "selection_policy.ranked.v1" in client.capabilities()
            assert "selection_policy.ranked.v1" in LocalContextClient(unknown).capabilities()
        else:
            with pytest.raises(LocalBrokerError) as known:
                client.capabilities()
            assert (known.value.code, known.value.dispatched) == ("IncompatibleWorker", False)
            with pytest.raises(LocalBrokerError) as absent:
                LocalContextClient(unknown).capabilities()
            assert (absent.value.code, absent.value.dispatched) == ("Transport", None)
        assert client.diagnostics()["pending"] == 0
        # Neither a true declaration nor a previous positive RPC revives revoked authority.
        broker.revoke("agent")
        forged = LocalBrokerConnection(connection.port, connection.epoch, connection.secret,
                                       agent_capabilities_supported=True)
        with pytest.raises(LocalBrokerError) as revoked:
            LocalContextClient(forged).capabilities()
        assert (revoked.value.code, revoked.value.dispatched) == ("Transport", False)


@pytest.mark.parametrize("declaration", [None, True, False])
def test_connection_profiles_preserve_v1_bytes_and_redaction(declaration):
    connection = LocalBrokerConnection(1234, "a" * 64, "b" * 64,
                                       agent_capabilities_supported=declaration)
    assert connection.export() == {"schema": "cigar.broker-client.v1", "host": "127.0.0.1",
                                   "port": 1234, "epoch": "a" * 64, "secret": "b" * 64}
    assert LocalBrokerConnection.from_config(connection.export_negotiated()).agent_capabilities_supported is declaration
    assert LocalBrokerConnection.from_config(connection.export()) == connection
    assert "b" * 64 not in repr(connection)


@pytest.mark.parametrize("bad", [1, "false", [], {}])
def test_invalid_declaration_refused(bad):
    config = LocalBrokerConnection(1234, "a" * 64, "b" * 64).export_negotiated()
    config["agent_capabilities_supported"] = bad
    with pytest.raises(LocalBrokerError, match="InvalidInput"):
        LocalBrokerConnection.from_config(config)
