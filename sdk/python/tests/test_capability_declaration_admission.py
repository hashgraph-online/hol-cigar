"""Independent public connection admission checks with a synthetic authenticated peer.

Checks wire/admission behavior, not native authorization or publisher identity.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import socket
import struct
import threading
from contextlib import contextmanager
from typing import Any, cast
from unittest.mock import patch

import pytest

from cigar_sdk import LocalBrokerConnection, LocalBrokerError, LocalContextClient

PROTOCOL = "cigar.context-broker.v1"


@contextmanager
def peer(declaration: bool | None, replies: list[tuple[str, Any]]):
    captured: list[dict[str, Any]] = []
    failures: list[BaseException] = []
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(5)

    def read(stream):
        def exact(length):
            result = bytearray()
            while len(result) < length:
                part = stream.recv(length - len(result))
                if not part:
                    raise EOFError("synthetic peer disconnected")
                result.extend(part)
            return bytes(result)

        length = struct.unpack(">I", exact(4))[0]
        assert length <= 2 * 1024 * 1024
        return json.loads(exact(length))

    def send(stream, value):
        body = json.dumps(value, separators=(",", ":")).encode()
        stream.sendall(struct.pack(">I", len(body)) + body)

    def serve():
        try:
            for operation, result in replies:
                with listener.accept()[0] as stream:
                    stream.settimeout(5)
                    hello = read(stream)
                    grant = hashlib.sha256(b"cigar.broker-grant-id.v1\0" + b"e" * 64 + b"a" * 64).hexdigest()
                    assert hello == {
                        "protocol": PROTOCOL,
                        "epoch": "e" * 64,
                        "grant_id": grant,
                        "nonce": hello["nonce"],
                    }
                    transcript = ("e" * 64 + grant + hello["nonce"] + "b" * 64).encode()
                    key = bytes.fromhex("a" * 64)
                    send(
                        stream,
                        {
                            "protocol": PROTOCOL,
                            "epoch": "e" * 64,
                            "grant_id": grant,
                            "client_nonce": hello["nonce"],
                            "server_nonce": "b" * 64,
                            "proof": hmac.digest(key, b"cigar.broker-server-proof.v1\0" + transcript, "sha256").hex(),
                        },
                    )
                    assert read(stream) == {
                        "protocol": PROTOCOL,
                        "proof": hmac.digest(key, b"cigar.broker-client-proof.v1\0" + transcript, "sha256").hex(),
                    }
                    command = read(stream)
                    assert command["command"]["op"] == operation
                    captured.append(command)
                    if isinstance(result, BaseException):
                        # Authenticating and then dropping one sent capability
                        # command must remain an unknown transport outcome.
                        continue
                    if callable(result):
                        result = result()
                    send(
                        stream,
                        {
                            "protocol": PROTOCOL,
                            "id": command["id"],
                            "timing": {"queue_us": 0, "service_us": 0},
                            "outcome": {"status": "ok", "result": result},
                        },
                    )
        except BaseException as error:
            failures.append(error)

    config = {
        "schema": "cigar.broker-client.v2",
        "host": "127.0.0.1",
        "port": listener.getsockname()[1],
        "epoch": "e" * 64,
        "secret": "a" * 64,
        "agent_capabilities_supported": declaration,
    }
    connection = LocalBrokerConnection.from_config(cast(Any, config))
    client = LocalContextClient(connection, max_pending=1, timeout=5)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield client, captured, connection
    finally:
        listener.close()
        thread.join(6)
        assert not thread.is_alive()
        assert not failures, failures
        assert len(captured) == len(replies)


def refusal(action, code):
    with pytest.raises(LocalBrokerError) as caught:
        action()
    assert caught.value.code == code
    assert caught.value.dispatched is False


def test_known_absence_never_opens_socket_for_new_features_and_keeps_legacy_call_usable():
    with peer(False, [("revalidate", None)]) as (client, captured, connection):
        with patch("cigar_sdk.broker.socket.socket") as opening:
            actions = [
                lambda: client.capabilities(),
                lambda: client.compile({"selection_policy": "ranked", "query": "synthetic"}),
                lambda: client.compile_ranked_checked({"selection_policy": "ranked"}, {}),
                lambda: client.preflight_budget({"query": "synthetic"}, {"model_allowance": 1024}),
                lambda: client.explain_ranked("synthetic-ticket"),
            ]
            for action in actions:
                refusal(action, "IncompatibleWorker")
                assert client.diagnostics()["pending"] == 0
            opening.assert_not_called()
        client.revalidate("synthetic-ticket")
        assert captured == [
            {
                "protocol": PROTOCOL,
                "id": 1,
                "wait_ms": 30000,
                "command": {"op": "revalidate", "ticket": "synthetic-ticket"},
            }
        ]
        assert connection.export() == {
            "schema": "cigar.broker-client.v1",
            "host": "127.0.0.1",
            "port": connection.port,
            "epoch": "e" * 64,
            "secret": "a" * 64,
        }


def test_known_absence_does_not_mask_bad_options_cancel_or_oversized_payload():
    with peer(False, [("revalidate", None)]) as (client, _, _):
        cancelled = threading.Event()
        cancelled.set()
        with patch("cigar_sdk.broker.socket.socket") as opening:
            refusal(lambda: client.capabilities(timeout=0), "InvalidInput")
            refusal(lambda: client.capabilities(cancel_event=cancelled), "Cancelled")
            refusal(
                lambda: client.compile({"selection_policy": "ranked", "query": "x" * (3 * 1024 * 1024)}),
                "LimitExceeded",
            )
            opening.assert_not_called()
        client.revalidate("still-usable")
        assert client.diagnostics()["pending"] == 0


def test_known_absence_respects_a_live_pending_slot():
    entered, release = threading.Event(), threading.Event()
    failures = []

    def response():
        entered.set()
        assert release.wait(5)
        return None

    with peer(False, [("revalidate", response)]) as (client, _, _):

        def pending():
            try:
                client.revalidate("in-flight")
            except BaseException as error:
                failures.append(error)

        thread = threading.Thread(target=pending, daemon=True)
        thread.start()
        try:
            assert entered.wait(5)
            assert client.diagnostics()["pending"] == 1
            with patch("cigar_sdk.broker.socket.socket") as opening:
                refusal(lambda: client.capabilities(), "Busy")
                opening.assert_not_called()
        finally:
            release.set()
            thread.join(5)
        assert not thread.is_alive() and not failures
        assert client.diagnostics()["pending"] == 0


@pytest.mark.parametrize("declaration", [True, None])
def test_positive_or_unknown_declaration_requires_authenticated_rpc_before_feature_dispatch(declaration):
    capabilities = {"schema": "cigar.agent-capabilities.v1", "capabilities": ["selection_policy.ranked.v1"]}
    with peer(declaration, [("capabilities", capabilities), ("compile_selection", {"synthetic": True})]) as (
        client,
        captured,
        _,
    ):
        assert client.compile({"selection_policy": "ranked", "query": "synthetic"}) == {"synthetic": True}
        assert [x["command"]["op"] for x in captured] == ["capabilities", "compile_selection"]
        assert client.diagnostics()["pending"] == 0


@pytest.mark.parametrize("declaration", [True, None])
def test_declaration_never_invents_a_missing_required_feature(declaration):
    capabilities = {"schema": "cigar.agent-capabilities.v1", "capabilities": []}
    with peer(declaration, [("capabilities", capabilities), ("revalidate", None)]) as (client, captured, _):
        refusal(lambda: client.compile({"selection_policy": "ranked"}), "IncompatibleWorker")
        client.revalidate("still-usable")
        assert [x["command"]["op"] for x in captured] == ["capabilities", "revalidate"]
        assert client.diagnostics()["pending"] == 0


@pytest.mark.parametrize("declaration", [True, None])
def test_capability_socket_close_stays_unknown_with_exactly_one_probe_and_no_feature_call(declaration):
    with peer(declaration, [("capabilities", EOFError()), ("revalidate", None)]) as (client, captured, _):
        with pytest.raises(LocalBrokerError) as caught:
            client.compile({"selection_policy": "ranked"})
        assert caught.value.code == "Transport" and caught.value.dispatched is None
        client.revalidate("following-valid")
        assert [x["command"]["op"] for x in captured] == ["capabilities", "revalidate"]
        assert client.diagnostics()["pending"] == 0


@pytest.mark.parametrize("declaration", [True, None])
@pytest.mark.parametrize(
    "payload",
    [
        {"schema": "wrong", "capabilities": []},
        {"schema": "cigar.agent-capabilities.v1", "capabilities": ["x"] * 65},
    ],
)
def test_malformed_acknowledged_capability_reply_preserves_query_dispatch(declaration, payload):
    with peer(declaration, [("capabilities", payload), ("revalidate", None)]) as (client, captured, _):
        with pytest.raises(LocalBrokerError) as caught:
            client.capabilities()
        client.revalidate("following-valid")
        assert [x["command"]["op"] for x in captured] == ["capabilities", "revalidate"]
        assert client.diagnostics()["pending"] == 0
        # This is an acknowledged capability query, never a feature command.
        assert caught.value.code == "IncompatibleWorker" and caught.value.dispatched is True


@pytest.mark.parametrize("field", ["schema", "host", "epoch", "secret"])
def test_config_rejects_string_subclasses_without_invoking_hooks(field):
    hooks = []

    class HookedString(str):
        def __eq__(self, other):
            hooks.append("eq")
            raise AssertionError("untrusted value comparison invoked")

        def __len__(self):
            hooks.append("len")
            raise AssertionError("untrusted value length invoked")

        def __iter__(self):
            hooks.append("iter")
            raise AssertionError("untrusted value iteration invoked")

    config = LocalBrokerConnection(1, "e" * 64, "a" * 64).export_negotiated()
    config[field] = HookedString(config[field])
    refusal(lambda: LocalBrokerConnection.from_config(config), "InvalidInput")
    assert hooks == []


@pytest.mark.parametrize("declaration", [True, False, None])
def test_default_v1_roundtrip_loses_declaration_while_explicit_v2_preserves_it(declaration):
    connection = LocalBrokerConnection(1, "e" * 64, "a" * 64, agent_capabilities_supported=declaration)
    default = connection.export()
    assert set(default) == {"schema", "host", "port", "epoch", "secret"}
    assert LocalBrokerConnection.from_config(default).agent_capabilities_supported is None
    negotiated = connection.export_negotiated()
    assert negotiated["schema"] == "cigar.broker-client.v2"
    assert negotiated["agent_capabilities_supported"] is declaration
    assert LocalBrokerConnection.from_config(negotiated).agent_capabilities_supported is declaration
    assert "a" * 64 not in repr(connection) and "e" * 64 not in repr(connection)
