"""Real-worker scope, exact budget boundaries and no retained authority."""

import os
import threading

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker, LocalContextClient


def test_exact_preflight_and_scoped_nonadmission():
    with LocalContextBroker("budget-sdk", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        provenance = {
            "authority": "fixture",
            "upstream_revision": "one",
            "observed_at_ms": 1,
            "valid_until_ms": None,
            "origin": "host",
            "derived_from": [],
        }
        broker.replace_source(
            "docs",
            broker.source_revision("docs"),
            [
                {"id": "root", "source": "docs", "text": "Mandatory root original evidence"},
                {"id": "dependency", "source": "docs", "text": "Full dependency evidence"},
            ],
            provenance,
        )
        broker.set_edge("root", "dependency", "requires", True, {"docs": broker.source_revision("docs")})
        broker.replace_source(
            "private",
            broker.source_revision("private"),
            [{"id": "PRIVATE_ID", "source": "private", "text": "SECRET evidence"}],
            provenance,
        )
        client = LocalContextClient(
            broker.grant(
                {"id": "reader", "allowed_sources": ["docs"], "policy_revision": "one"}, limits={"max_tickets": 1}
            )
        )
        request = {"required": ["root"], "reserve_tokens": 20, "max_tokens": 4096, "selection_policy": "ranked"}
        budget = {"model_allowance": 4096, "answer_reserve": 100, "tool_reserve": 50}
        if "budget_preflight.v1" not in broker.capabilities()["capabilities"]:
            with pytest.raises(LocalBrokerError) as error:
                client.preflight_budget(request, budget)
            # This direct host-issued connection retains the Hello absence witness.
            # Imported v1 connections instead remain unknown (separate native test).
            assert error.value.code == "IncompatibleWorker" and error.value.dispatched is False
            with pytest.raises(LocalBrokerError) as checked_error:
                client.compile_ranked_checked(request, {"docs": broker.source_revision("docs")})
            assert checked_error.value.code == "IncompatibleWorker" and checked_error.value.dispatched is False
            return
        revision = broker.source_revision("docs")
        before = broker.pressure_diagnostics()["retained"]
        report = client.preflight_budget(request, budget)
        assert report["schema"] == "cigar.budget-preflight.v1" and report["required_fits"]
        assert report["required_closure_blocks"] == 2 and report["admission_checked"] is False
        assert report["minimum_model_allowance"] == report["required_closure_tokens"] + 170
        assert broker.pressure_diagnostics()["retained"] == before
        assert broker.source_revision("docs") == revision
        assert not client.preflight_budget(
            request, {**budget, "model_allowance": report["minimum_model_allowance"] - 1}
        )["required_fits"]
        assert not client.preflight_budget({**request, "max_blocks": 1}, budget)["block_limit_satisfied"]
        exact = {**request, "max_tokens": report["minimum_context_allowance"]}
        compiled = client.compile(exact)
        assert compiled["context"]["snapshot"]["stats"]["rendered_tokens"] == report["required_closure_tokens"]
        assert client.preflight_budget(exact, budget)["required_fits"]
        with pytest.raises(LocalBrokerError, match="Quota"):
            client.compile(exact)
        client.forget_ticket(compiled["ticket"])
        with pytest.raises(LocalBrokerError, match="BudgetUnsatisfiable"):
            client.compile({**exact, "max_tokens": exact["max_tokens"] - 1})
        for required in (["PRIVATE_ID"], ["UNKNOWN_ID"]):
            with pytest.raises(LocalBrokerError, match="RequiredUnavailable"):
                client.preflight_budget({**request, "required": required}, budget)
        cancel = threading.Event()
        cancel.set()
        with pytest.raises(LocalBrokerError) as cancelled:
            client.preflight_budget(request, budget, cancel_event=cancel)
        assert cancelled.value.code == "Cancelled" and cancelled.value.dispatched is False
