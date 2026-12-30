"""Exercise negotiation, cancellation and transport boundaries without a live listener."""

from __future__ import annotations

import errno
import os
import threading
import time
from unittest.mock import Mock

import pytest

from cigar_sdk import broker
from cigar_sdk.context import LocalContextError, _WorkerChannel

RANKED = {"selection_policy": "ranked"}
CALLS = [
    ("compile", (RANKED,)),
    ("compile_ranked_checked", (RANKED, {})),
    ("preflight_budget", (RANKED, {})),
    ("explain_ranked", ("ticket",)),
]
ALL = ["selection_policy.ranked.v1", "compile_ranked_checked.v1", "budget_preflight.v1", "ranked_explanation.v1"]


@pytest.fixture
def client(monkeypatch):
    connection = broker.LocalBrokerConnection(1, "1" * 64, "2" * 64)
    instance = broker.LocalContextClient(connection, max_pending=1)
    monkeypatch.setattr(instance, "_call", Mock(side_effect=AssertionError("unexpected dispatch")))
    return instance


def refused(function, code, *args, **kwargs):
    with pytest.raises(broker.LocalBrokerError) as error:
        function(*args, **kwargs)
    assert error.value.code == code
    assert error.value.dispatched is False


def test_credentials_reject_incorrect_schema_and_declaration_types(client):
    connection = client._connection
    cfg = connection.export()
    refused(broker.LocalBrokerConnection, "InvalidInput", 1, "1" * 64, "2" * 64, agent_capabilities_supported=1)
    for bad in ({}, {**cfg, 42: "test"}, {**cfg, "port": True}, {**cfg, "schema": "unrecognized"}):
        refused(broker.LocalBrokerConnection.from_config, "InvalidInput", bad)


@pytest.mark.parametrize("timeout", [True, None, "1", 10**400, -(10**400), float("nan"), float("inf"), 0])
def test_bad_channel_deadline_precedes_worker_resolution(timeout):
    with pytest.raises(LocalContextError) as error:
        _WorkerChannel("missing-worker", timeout, ())
    assert error.value.code == "InvalidInput"


@pytest.mark.parametrize("timeout", [True, 10**400, -(10**400), float("nan"), float("inf"), 0])
def test_all_invalid_deadlines_are_rejected_before_negotiation(client, timeout):
    for name, args in CALLS:
        refused(getattr(client, name), "InvalidInput", *args, timeout=timeout)
    refused(broker.LocalContextClient._call, "InvalidInput", client, {"op": "capabilities"}, timeout=timeout)
    client._call.assert_not_called()


@pytest.mark.parametrize("name,args", CALLS)
def test_capability_check_and_timeout_before_dispatch(client, monkeypatch, name, args):
    method = getattr(client, name)
    client._capabilities = []
    refused(method, "IncompatibleWorker", *args)
    client._capabilities = ALL
    monkeypatch.setattr(broker, "_remaining", Mock(side_effect=TimeoutError))
    refused(method, "Timeout", *args)
    client._call.assert_not_called()


def test_busy_cancelled_forked_and_expired_calls_release_their_slot(client):
    refused(client.compile_ranked_checked, "InvalidInput", {}, {})
    refused(client.preflight_budget, "InvalidInput", {}, None)
    refused(client.compile, "InvalidInput", RANKED, cancel_event=True)
    client._owner_pid = os.getpid() + 1
    refused(client.compile, "ForkedProcess", RANKED)
    client._owner_pid = os.getpid()
    with client._slots:
        refused(client.compile, "Busy", RANKED)
    cancelled = threading.Event()
    cancelled.set()
    refused(client.compile, "Cancelled", RANKED, cancel_event=cancelled)
    refused(client._validate_before_negotiation, "Timeout", {"op": "compile_selection"}, time.monotonic() - 1, None)
    client._capabilities = ["budget_preflight.v1"]
    refused(client.preflight_budget, "IncompatibleWorker", RANKED, {})
    assert client._slots.acquire(blocking=False)
    client._slots.release()
    client._call.assert_not_called()


def test_dispatched_capability_refusal_remains_dispatched(client):
    client._call.side_effect = broker.LocalBrokerError("InvalidInput", dispatched=True)
    with pytest.raises(broker.LocalBrokerError) as error:
        client.capabilities()
    assert error.value.code == "IncompatibleWorker" and error.value.dispatched is True
    client._call.assert_called_once()


def test_nonblocking_connect_reports_immediate_and_delayed_refusal(monkeypatch):
    event = threading.Event()
    stream = Mock()
    stream.connect_ex.return_value = errno.ECONNREFUSED
    with pytest.raises(OSError) as err:
        broker._connect(stream, 1, time.monotonic() + 5, event)
    assert err.value.errno == errno.ECONNREFUSED
    stream.connect_ex.return_value = errno.EINPROGRESS
    stream.getsockopt.return_value = errno.ECONNREFUSED
    poll = Mock(side_effect=[([], [], []), ([], [], [stream])])
    monkeypatch.setattr(broker.select, "select", poll)
    with pytest.raises(OSError) as err:
        broker._connect(stream, 1, time.monotonic() + 5, event)
    assert err.value.errno == errno.ECONNREFUSED and poll.call_count == 2


def test_partial_send_timeout_resumes_at_the_same_offset_then_fails_on_eof():
    stream = Mock()
    stream.send.side_effect = [4, TimeoutError, 0]
    with pytest.raises(OSError, match="closed stream"):
        broker._send(stream, b"payload", time.monotonic() + 5, threading.Event())
    assert [bytes(call.args[0]) for call in stream.send.call_args_list] == [
        b"\x00\x00\x00\x07payload",
        b"payload",
        b"payload",
    ]
