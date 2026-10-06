"""The three real applications execute through scoped native broker clients."""

import json
import os
from pathlib import Path

import pytest

from cigar_sdk.examples.reference_apps import run_reference_app

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/reference-apps-v1.json"


def selected(evidence):
    return {citation["node_id"] for block in evidence["blocks"] for citation in block["citations"]}


@pytest.mark.parametrize("application", ["department", "engineering", "launch"])
def test_reference_application_authority_review_updates_and_cleanup(application, tmp_path):
    fixture = json.loads(FIXTURE.read_text())
    result = run_reference_app(application, fixture, worker_path=os.environ.get("CIGAR_TEST_WORKER"))["result"]
    # A second execution exercises host/worker cleanup and fresh identities.
    again = run_reference_app(application, fixture, worker_path=os.environ.get("CIGAR_TEST_WORKER"))["result"]
    assert {key: value for key, value in result.items() if not key.startswith("prov_")} == {
        key: value for key, value in again.items() if not key.startswith("prov_")
    }
    if application == "department":
        assert selected(result["evidence"]) == {"leave", "exception"}
        assert selected(result["hr_evidence"]) == {"payroll"}
        assert "SYNTHETIC_PRIVATE" not in result["evidence"]["rendered"]
        assert result["reviewed"] == "release"
        assert result["unreviewed"] == result["unsupported"] == "abstain"
        assert result["private_denial"] == "RequiredUnavailable"
        assert result["revoked_denial"] == "Transport"
        assert result["revoke_applied"] is True and result["revoked_dispatched"] is False
        assert result["stale_denial"] == result["expired_denial"] == "Stale"
        assert fixture["department"]["replacement"]["text"] in result["updated_evidence"]["rendered"]
    elif application == "engineering":
        assert selected(result["evidence"]) == {doc["id"] for doc in fixture["engineering"]["documents"]}
        assert result["reviewed"] == "release" and result["unsupported"] == "abstain"
        assert result["stale_denial"] == "Stale" and result["cas_denial"] == "Conflict"
        assert result["budget_denial"] == "BudgetUnsatisfiable"
        assert result["delta"] == {"inserted": 0, "replaced": 1, "removed": 0, "unchanged": 0}
        assert fixture["engineering"]["replacement"]["text"] in result["updated_evidence"]["rendered"]
    else:
        assert (result["workers"], result["agents"], result["external_effects"]) == (3, 6, 0)
        assert (result["initial_state"], result["after_origin_change"]) == ("ready", "blocked")
        assert selected(result["assembled"]) == {
            "marketing-ready",
            "review-policy",
            "received-engineering",
            "received-product",
        }
        for packet in result["packets"]:
            assert packet["review"] == "release" and packet["unreviewed"] == "abstain"
            assert packet["foreign_ticket_denial"] == "AccessDenied"
    (tmp_path / (application + ".json")).write_text(json.dumps(result))
