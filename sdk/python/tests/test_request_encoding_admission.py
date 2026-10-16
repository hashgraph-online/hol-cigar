"""Independent public-client encoding probes; synthetic peer, no native/model data.

The peer verifies authentication and exact wire bytes, not native command semantics.
Oversized caller inputs are allocated before measuring SDK scratch allocation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import socket
import struct
import threading
import tracemalloc
from typing import Any, cast
from unittest.mock import patch

import pytest

from cigar_sdk import LocalBrokerConnection, LocalBrokerError, LocalContextClient
from cigar_sdk._json_frame import FrameEncodingError, encode_frame

PROTOCOL = "cigar.context-broker.v1"
MAX_FRAME = 2 * 1024 * 1024


def legacy_frame(command: dict[str, Any]) -> bytes:
    return json.dumps(
        {"protocol": PROTOCOL, "id": 1, "wait_ms": 30_000, "command": command},
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


@pytest.fixture
def peer():
    captured: list[bytes] = []
    failures: list[BaseException] = []
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)

    def read(stream: socket.socket) -> bytes:
        def exact(length: int) -> bytes:
            data = bytearray()
            while len(data) < length:
                part = stream.recv(length - len(data))
                if not part:
                    raise EOFError("synthetic peer disconnected")
                data.extend(part)
            return bytes(data)

        length = struct.unpack(">I", exact(4))[0]
        assert length <= MAX_FRAME
        return exact(length)

    def send(stream: socket.socket, value: dict[str, Any]) -> None:
        body = json.dumps(value, separators=(",", ":")).encode()
        stream.sendall(struct.pack(">I", len(body)) + body)

    def run() -> None:
        try:
            with listener.accept()[0] as stream:
                stream.settimeout(5)
                hello = json.loads(read(stream))
                grant = hashlib.sha256(b"cigar.broker-grant-id.v1\0" + b"e" * 64 + b"a" * 64).hexdigest()
                assert hello == {"protocol": PROTOCOL, "epoch": "e" * 64, "grant_id": grant, "nonce": hello["nonce"]}
                transcript = ("e" * 64 + grant + hello["nonce"] + "b" * 64).encode("ascii")
                key = bytes.fromhex("a" * 64)
                send(stream, {
                    "protocol": PROTOCOL, "epoch": "e" * 64, "grant_id": grant,
                    "client_nonce": hello["nonce"], "server_nonce": "b" * 64,
                    "proof": hmac.digest(key, b"cigar.broker-server-proof.v1\0" + transcript, "sha256").hex(),
                })
                assert json.loads(read(stream)) == {
                    "protocol": PROTOCOL,
                    "proof": hmac.digest(key, b"cigar.broker-client-proof.v1\0" + transcript, "sha256").hex(),
                }
                captured.append(read(stream))
                send(stream, {
                    "protocol": PROTOCOL, "id": 1,
                    "outcome": {"status": "ok", "result": {"submission_id": "synthetic-ok"}},
                    "timing": {"queue_us": 0, "service_us": 0},
                })
        except BaseException as error:
            failures.append(error)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    client = LocalContextClient(LocalBrokerConnection(listener.getsockname()[1], "e" * 64, "a" * 64), max_pending=1)
    try:
        yield client, captured
    finally:
        listener.close()
        thread.join(6)
        assert not thread.is_alive()
        assert not failures, failures


@pytest.mark.parametrize("text", ["", "Café\r\n🦉", "\x00\b\f\n\r\t\"\\", "\u2028\u2029"])
def test_public_ticket_preserves_exact_legacy_utf8(peer, text):
    client, captured = peer
    client.revalidate(text)
    assert captured == [legacy_frame({"op": "revalidate", "ticket": text})]
    assert client.diagnostics()["pending"] == 0


def test_public_draft_preserves_nested_plain_json_wire(peer):
    client, captured = peer
    draft = {"snapshot_id": "synthetic", "claims": [], "probe": {
        "10": 1, "2": -0.0, "unicode-key-🦉": [None, True, False, 1.25, 1e-12, {"escaped\nkey": "Café"}],
        "shared": [None, None], "tuple": ("tuple-array", None), "prototype-key": {"__proto__": "ordinary JSON"},
    }}
    assert client.submit_answer("synthetic-ticket", cast(Any, draft)) == "synthetic-ok"
    assert captured == [legacy_frame({"op": "submit_answer", "ticket": "synthetic-ticket", "draft": draft})]
    assert client.diagnostics()["pending"] == 0


def test_legacy_selection_policy_preserves_default_compile_wire(peer):
    client, captured = peer
    request = {"query": "Café evidence", "required": ["fact"], "selection_policy": "legacy"}
    client.compile(cast(Any, request))
    assert captured == [legacy_frame({"op": "compile", "request": {"query": "Café evidence", "required": ["fact"]}})]
    assert request["selection_policy"] == "legacy"
    assert client.diagnostics()["pending"] == 0


@pytest.mark.parametrize("char", ["x", "é", "🦉", "\n"])
def test_exact_frame_boundary_is_admitted(peer, char):
    client, captured = peer
    overhead = len(legacy_frame({"op": "revalidate", "ticket": ""}))
    unit = len(json.dumps(char, ensure_ascii=False)[1:-1].encode())
    count, remainder = divmod(MAX_FRAME - overhead, unit)
    ticket = char * count + "x" * remainder
    expected = legacy_frame({"op": "revalidate", "ticket": ticket})
    assert len(expected) == MAX_FRAME
    with patch("cigar_sdk.broker.socket.socket") as opening:
        with pytest.raises(LocalBrokerError) as raised:
            client.revalidate(ticket + "x")
        opening.assert_not_called()
    assert raised.value.code == "LimitExceeded" and raised.value.dispatched is False
    assert client.diagnostics()["pending"] == 0
    client.revalidate(ticket)
    assert captured == [expected]


@pytest.mark.parametrize("shape", ["value", "key", "many-items"])
def test_oversize_refuses_without_socket_and_with_bounded_scratch(shape):
    # Caller-owned input is outside the measured SDK allocation window.
    text = "PRIVATE_INPUT_" + "x" * (16 * 1024 * 1024)
    payload: Any = text if shape == "value" else {text: 0} if shape == "key" else [None] * (MAX_FRAME // 5 + 1)
    client = LocalContextClient(LocalBrokerConnection(1, "e" * 64, "a" * 64), max_pending=1)
    with patch("cigar_sdk.broker.socket.socket") as opening:
        tracemalloc.start()
        try:
            with pytest.raises(LocalBrokerError) as raised:
                client.revalidate(cast(Any, payload))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        opening.assert_not_called()
    assert raised.value.code == "LimitExceeded" and raised.value.dispatched is False
    assert peak <= 4 * MAX_FRAME, f"SDK scratch {peak} exceeds four frame budgets"
    assert "PRIVATE_INPUT" not in str(raised.value)
    state = client.diagnostics()
    assert state["pending"] == 0 and state["last_call"]["outcome"] == "LimitExceeded"


@pytest.mark.parametrize("kind", ["cycle", "nonfinite", "surrogate", "object", "dict-hook", "list-hook"])
def test_unsupported_payload_does_not_execute_hooks_and_releases_admission(peer, kind):
    client, captured = peer
    hooks: list[str] = []

    class DictHook(dict):
        def items(self):
            hooks.append("items")
            raise AssertionError("PRIVATE_HOOK")

    class ListHook(list):
        def __iter__(self):
            hooks.append("iterate")
            raise AssertionError("PRIVATE_HOOK")

    cyclic: list[Any] = []
    cyclic.append(cyclic)
    payload = {"cycle": cyclic, "nonfinite": float("nan"), "surrogate": "\ud800", "object": object(),
               "dict-hook": DictHook({"x": 1}), "list-hook": ListHook([1])}[kind]
    with patch("cigar_sdk.broker.socket.socket") as opening:
        with pytest.raises(LocalBrokerError) as raised:
            client.revalidate(cast(Any, payload))
        opening.assert_not_called()
    assert raised.value.code == "InvalidInput" and raised.value.dispatched is False
    assert not hooks
    assert client.diagnostics()["pending"] == 0
    assert "PRIVATE" not in json.dumps(client.diagnostics()) + str(raised.value)
    client.revalidate("following-valid-call")
    assert captured == [legacy_frame({"op": "revalidate", "ticket": "following-valid-call"})]


def test_elapsed_encoding_deadline_refuses_before_socket(monkeypatch):
    client = LocalContextClient(LocalBrokerConnection(1, "e" * 64, "a" * 64), max_pending=1)
    ticks = iter([0.0, *([2.0] * 1000)])
    monkeypatch.setattr("cigar_sdk.broker.time.monotonic", lambda: next(ticks))
    with patch("cigar_sdk.broker.socket.socket") as opening:
        with pytest.raises(LocalBrokerError) as raised:
            client.revalidate("x" * 100_000, timeout=1)
        opening.assert_not_called()
    assert raised.value.code == "Timeout" and raised.value.dispatched is False
    assert client.diagnostics()["pending"] == 0


def test_compile_policy_detection_does_not_execute_mapping_hooks():
    hooks: list[str] = []

    class RequestHook(dict):
        def get(self, *args):
            hooks.append("get")
            raise AssertionError("PRIVATE_POLICY_HOOK")

    client = LocalContextClient(LocalBrokerConnection(1, "e" * 64, "a" * 64), max_pending=1)
    with patch("cigar_sdk.broker.socket.socket") as opening:
        with pytest.raises(LocalBrokerError) as raised:
            client.compile(cast(Any, RequestHook(query="synthetic")))
        opening.assert_not_called()
    assert raised.value.code == "InvalidInput" and raised.value.dispatched is False
    assert not hooks and client.diagnostics()["pending"] == 0


def test_legacy_policy_removal_does_not_copy_an_unbounded_request():
    request = {f"probe-{index}": 0 for index in range(600_000)}
    request["selection_policy"] = cast(Any, "legacy")
    client = LocalContextClient(LocalBrokerConnection(1, "e" * 64, "a" * 64), max_pending=1)
    with patch("cigar_sdk.broker.socket.socket") as opening:
        tracemalloc.start()
        try:
            with pytest.raises(LocalBrokerError) as raised:
                client.compile(cast(Any, request))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        opening.assert_not_called()
    assert raised.value.code == "LimitExceeded" and raised.value.dispatched is False
    assert peak <= 4 * MAX_FRAME, f"legacy policy processing scratch {peak} exceeds four frame budgets"
    assert client.diagnostics()["pending"] == 0


@pytest.mark.parametrize("operation", ["compile", "compile_ranked_checked", "preflight_budget"])
def test_oversized_ranked_input_refuses_before_capability_negotiation(operation):
    request = {"selection_policy": "ranked", "query": "x" * (16 * 1024 * 1024)}
    client = LocalContextClient(LocalBrokerConnection(1, "e" * 64, "a" * 64), max_pending=1)
    with patch.object(client, "capabilities") as capabilities, patch("cigar_sdk.broker.socket.socket") as opening:
        with pytest.raises(LocalBrokerError) as raised:
            if operation == "compile":
                client.compile(cast(Any, request))
            elif operation == "compile_ranked_checked":
                client.compile_ranked_checked(cast(Any, request), {})
            else:
                client.preflight_budget(cast(Any, request), cast(Any, {}))
        capabilities.assert_not_called()
        opening.assert_not_called()
    assert raised.value.code == "LimitExceeded" and raised.value.dispatched is False
    assert client.diagnostics()["pending"] == 0


@pytest.mark.parametrize(
    "text",
    [
        "".join(chr(code) for code in range(32)) + '\"\\/é🦉\u2028\u2029',
        "x" * 1023 + "\n\"\\é🦉" + "y" * 1024,
        "\n" * 2050,
    ],
)
def test_chunked_native_escaping_matches_independent_legacy_wire(text):
    value = {"key\n\"\\": [text, True, None, -7, 1.5]}
    expected = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    assert encode_frame(value, len(expected), lambda: None) == expected
    with pytest.raises(FrameEncodingError) as raised:
        encode_frame(value, len(expected) - 1, lambda: None)
    assert raised.value.code == "LimitExceeded"


def test_native_escaping_retains_bounded_chunks_and_poll_cadence():
    from json.encoder import encode_basestring

    chunks: list[int] = []
    polls: list[None] = []

    def escape(chunk):
        chunks.append(len(chunk))
        return encode_basestring(chunk)

    text = "é" * 2050
    expected = json.dumps(text, ensure_ascii=False).encode("utf-8")
    with patch("cigar_sdk._json_frame.encode_basestring", side_effect=escape):
        assert encode_frame(text, len(expected), lambda: polls.append(None)) == expected
    assert chunks == [1024, 1024, 2]
    # One visit, opening/closing quotes, three chunks, and final completion.
    assert len(polls) == 7


def test_native_escaping_cancellation_stops_before_next_chunk():
    from json.encoder import encode_basestring

    chunks: list[int] = []
    polls = 0

    def escape(chunk):
        chunks.append(len(chunk))
        return encode_basestring(chunk)

    def cancel():
        nonlocal polls
        polls += 1
        if polls == 3:
            raise TimeoutError("synthetic encoding deadline")

    with patch("cigar_sdk._json_frame.encode_basestring", side_effect=escape):
        with pytest.raises(TimeoutError):
            encode_frame("x" * 4096, 8192, cancel)
    assert polls == 3 and chunks == [1024]


@pytest.mark.parametrize("text", ["\ud800", "\udfff", "x" * 1023 + "\ud800"])
def test_native_escaping_preserves_strict_surrogate_rejection(text):
    with pytest.raises(UnicodeEncodeError):
        json.dumps(text, ensure_ascii=False).encode("utf-8")
    with pytest.raises(UnicodeEncodeError):
        encode_frame(text, 8192, lambda: None)


def test_native_escaping_length_refusal_precedes_native_work():
    with patch("cigar_sdk._json_frame.encode_basestring") as escaping:
        with pytest.raises(FrameEncodingError) as raised:
            encode_frame("x" * 4096, 64, lambda: None)
    escaping.assert_not_called()
    assert raised.value.code == "LimitExceeded"


def test_native_escaping_does_not_admit_string_subclass_hooks():
    hooks: list[str] = []

    class StringHook(str):
        def __getitem__(self, key):
            hooks.append("slice")
            raise AssertionError("string hook must not execute")

    with patch("cigar_sdk._json_frame.encode_basestring") as escaping:
        with pytest.raises(FrameEncodingError) as raised:
            encode_frame(StringHook("synthetic"), 8192, lambda: None)
    escaping.assert_not_called()
    assert not hooks and raised.value.code == "InvalidInput"
