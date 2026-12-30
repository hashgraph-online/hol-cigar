"""Paired PROV fixtures, independent parsers and actual native authority checks."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from prov.model import ProvDocument
from rdflib import Graph, Namespace, URIRef

from cigar_sdk import LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.prov import ProvError, export_context, export_sources, parse_json, to_json, to_turtle

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
DOMAIN = "prov-fixture"


class FixtureClient:
    def __init__(self, fixture: dict[str, Any]):
        self.fixture = fixture
        self.calls: list[tuple[str, str]] = []

    def explain(self, ticket):
        assert ticket == self.fixture["context"]["ticket"]
        self.calls.append(("explain", ticket))
        return copy.deepcopy(self.fixture["trace"])

    def citations(self, ticket, node):
        assert ticket == self.fixture["context"]["ticket"]
        self.calls.append(("citations", node))
        return copy.deepcopy(self.fixture["citations"][node])

    def source_revision(self, source):
        self.calls.append(("source_revision", source))
        return copy.deepcopy(self.fixture["revisions"][source])


class FixtureHost(FixtureClient):
    def provenance(self, source):
        self.calls.append(("provenance", source))
        return copy.deepcopy(self.fixture["provenance"][source])


@pytest.fixture
def fixture():
    return json.loads((FIXTURES / "prov-v1.json").read_text())


def documents(fixture):
    return {
        "context": export_context(FixtureClient(fixture), fixture["context"], expected_domain=DOMAIN),
        "host_subset": export_sources(FixtureHost(fixture), ["public"], declared_domain=DOMAIN),
        "host_full": export_sources(FixtureHost(fixture), ["HIDDEN_SOURCE", "public"], declared_domain=DOMAIN),
    }


def test_shared_golden_json_and_turtle(fixture):
    expected = json.loads((FIXTURES / "prov-v1-expected.json").read_text())
    actual = {}
    for name, document in documents(fixture).items():
        actual[name] = {
            "json": to_json(document, expected_domain=DOMAIN),
            "turtle": to_turtle(document, expected_domain=DOMAIN),
        }
        assert parse_json(actual[name]["json"].encode(), expected_domain=DOMAIN) == document
    assert actual == expected
    if destination := os.environ.get("CIGAR_TEST_PROV_OUTPUT"):
        with Path(destination).open("x", encoding="utf-8") as stream:
            json.dump(actual, stream, sort_keys=True)


def test_independent_prov_json_and_rdf_parsers_preserve_entities_and_derivations(fixture):
    prov = Namespace("http://www.w3.org/ns/prov#")
    record = "urn:cigar:prov:v1:"
    for document in documents(fixture).values():
        serialized = to_json(document, expected_domain=DOMAIN)
        parsed = ProvDocument.deserialize(content=serialized, format="json")
        roundtrip = json.loads(parsed.serialize(format="json"))
        # The independent library canonicalizes JSON integers into typed RDF
        # literals and alpha-renames blank relation identifiers. Require named
        # IDs and attributes unchanged, and compare the exact relation multiset.
        for attrs in roundtrip.get("entity", {}).values():
            for key in ("cigar:startLine", "cigar:endLine"):
                if key in attrs:
                    value = attrs[key]
                    assert value["type"] == "xsd:int"
                    attrs[key] = int(value["$"])
        for identity, attrs in roundtrip.get("activity", {}).items():
            for key in ("cigar:observedAtTime", "cigar:validUntilTime"):
                if key in attrs:
                    original = document["activity"][identity][key]
                    assert attrs[key]["type"] == original["type"] == "xsd:dateTime"
                    assert datetime.fromisoformat(attrs[key]["$"]) == datetime.fromisoformat(original["$"])
                    attrs[key]["$"] = original["$"]
        for section in ("entity", "activity", "agent"):
            assert roundtrip.get(section, {}) == document[section]
        for section in ("wasDerivedFrom", "used", "wasGeneratedBy", "wasAssociatedWith"):
            assert sorted(json.dumps(attrs, sort_keys=True) for attrs in roundtrip.get(section, {}).values()) == sorted(
                json.dumps(attrs, sort_keys=True) for attrs in document[section].values()
            )
        rdf = Graph().parse(data=to_turtle(document, expected_domain=DOMAIN), format="turtle")
        for identity in document["entity"]:
            assert (URIRef(record + identity.removeprefix("record:")), None, None) in rdf
        for relation in document["wasDerivedFrom"].values():
            generated = URIRef(record + relation["prov:generatedEntity"].removeprefix("record:"))
            used = URIRef(record + relation["prov:usedEntity"].removeprefix("record:"))
            assert (generated, prov.wasDerivedFrom, used) in rdf


def test_export_never_reads_or_hashes_unselected_lineage(fixture):
    client = FixtureClient(fixture)
    document = export_context(client, fixture["context"], expected_domain=DOMAIN, declared_actor="PRIVATE_EMPLOYEE")
    assert [call for call in client.calls if call[0] == "source_revision"] == [("source_revision", "public")]
    host = FixtureHost(fixture)
    subset = export_sources(host, ["public"], declared_domain=DOMAIN)
    assert all(source == "public" for _, source in host.calls)
    for value in (document, subset):
        serialized = to_json(value, expected_domain=DOMAIN)
        assert "PRIVATE_" not in serialized and "HIDDEN_SOURCE" not in serialized
        hidden_digest = hashlib.sha256(json.dumps("HIDDEN_SOURCE").encode()).hexdigest()
        assert hidden_digest not in serialized
    assert not subset["wasDerivedFrom"]
    assert all(attrs["cigar:lineageIncomplete"] for attrs in subset["entity"].values())
    full = export_sources(FixtureHost(fixture), ["public", "HIDDEN_SOURCE"], declared_domain=DOMAIN)
    assert len(full["wasDerivedFrom"]) == 1
    assert not any(attrs["cigar:lineageIncomplete"] for attrs in full["entity"].values())


def test_historical_dependency_is_not_rebound_to_current_revision(fixture):
    fixture["revisions"]["HIDDEN_SOURCE"]["version"] = "9"
    value = export_sources(FixtureHost(fixture), ["public", "HIDDEN_SOURCE"], declared_domain=DOMAIN)
    assert not value["wasDerivedFrom"]
    assert all(attrs["cigar:lineageIncomplete"] for attrs in value["entity"].values())


def test_labels_require_explicit_opt_in_and_escape_valid_turtle(fixture):
    actor = 'employee "quoted"\nÅ👩'
    default = export_context(FixtureClient(fixture), fixture["context"], expected_domain=DOMAIN, declared_actor=actor)
    assert all("prov:label" not in attrs for attrs in default["agent"].values())
    labeled = export_context(
        FixtureClient(fixture), fixture["context"], expected_domain=DOMAIN, declared_actor=actor, include_labels=True
    )
    assert any(attrs.get("prov:label") == actor for attrs in labeled["agent"].values())
    assert Graph().parse(data=to_turtle(labeled, expected_domain=DOMAIN), format="turtle")


def test_context_final_recheck_rejects_inconsistent_selection(fixture):
    class ChangedClient(FixtureClient):
        def explain(self, ticket):
            value = super().explain(ticket)
            if len([call for call in self.calls if call[0] == "explain"]) > 1:
                value["steps"] = []
            return value

    with pytest.raises(ProvError, match="InconsistentProvView"):
        export_context(ChangedClient(fixture), fixture["context"], expected_domain=DOMAIN)


def test_host_final_recheck_rejects_concurrent_source_change(fixture):
    class ChangedHost(FixtureHost):
        def source_revision(self, source):
            value = super().source_revision(source)
            if len([call for call in self.calls if call[0] == "source_revision"]) > 1:
                value["version"] = "2"
            return value

    with pytest.raises(ProvError, match="InconsistentProvView"):
        export_sources(ChangedHost(fixture), ["public"], declared_domain=DOMAIN)


@pytest.mark.parametrize(
    "mutation",
    [
        "secret",
        "domain",
        "namespace",
        "dangling",
        "wrong_target",
        "version",
        "line",
        "surrogate",
        "empty",
        "missing_field",
        "inconsistent_lines",
    ],
)
def test_untrusted_profile_rejects_invalid_records(fixture, mutation):
    document = documents(fixture)["context"]
    source = next(attrs for attrs in document["entity"].values() if attrs["prov:type"]["$"] == "cigar:SourceRevision")
    evidence = next(attrs for attrs in document["entity"].values() if attrs["prov:type"]["$"] == "cigar:EvidenceRange")
    if mutation == "secret":
        source["cigar:bearer"] = "PRIVATE_BEARER"
    elif mutation == "domain":
        source["cigar:domainDigest"] = "0" * 64
    elif mutation == "namespace":
        document["prefix"]["record"] = "https://untrusted.invalid/"
    elif mutation == "dangling":
        next(iter(document["used"].values()))["prov:entity"] = "record:source_" + "0" * 64
    elif mutation == "wrong_target":
        next(iter(document["used"].values()))["prov:entity"] = next(iter(document["agent"]))
    elif mutation == "version":
        source["cigar:version"] = "18446744073709551616"
    elif mutation == "line":
        evidence["cigar:startLine"] = 2**53
    elif mutation == "missing_field":
        del source["cigar:version"]
    elif mutation == "inconsistent_lines":
        evidence["cigar:startLine"] = 5
    elif mutation == "surrogate":
        source["prov:label"] = "\ud800"
    elif mutation == "empty":
        for section in document:
            if section != "prefix":
                document[section] = {}
    with pytest.raises(ProvError):
        parse_json(json.dumps(document), expected_domain=DOMAIN)


def test_invalid_admitted_timestamp_rejected_on_import(fixture):
    document = documents(fixture)["host_subset"]
    next(iter(document["activity"].values()))["cigar:observedAtTime"]["$"] = "1970-13-01T00:00:00.001Z"
    with pytest.raises(ProvError):
        parse_json(json.dumps(document), expected_domain=DOMAIN)


@pytest.mark.parametrize(
    "payload", [b"\xff", '{"prefix":{},"prefix":{}}', '{"a":NaN}', "{" * 10000, " " * (4 * 1024**2 + 1)],
    ids=["invalid-utf8", "duplicate-key", "nonfinite", "too-deep", "oversize"],
)
def test_parser_rejects_invalid_utf8_duplicate_nonfinite_deep_or_oversize_payload(payload):
    with pytest.raises(ProvError):
        parse_json(payload, expected_domain=DOMAIN)


@pytest.mark.parametrize("sources", [[], ["public", "public"], "public", ["x" + str(i) for i in range(257)]])
def test_host_scope_is_explicit_unique_bounded(fixture, sources):
    with pytest.raises(ProvError):
        export_sources(FixtureHost(fixture), sources, declared_domain=DOMAIN)


@pytest.mark.parametrize(
    "change", ["revocation", "forgotten", "metadata", "foreign_ticket", "domain", "final_revocation"]
)
def test_native_ticket_authority_and_currentness(change):
    with LocalContextBroker("prov-native", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        hidden = {
            "authority": "PRIVATE_AUTHORITY",
            "upstream_revision": "1",
            "observed_at_ms": 1,
            "valid_until_ms": None,
            "origin": "host",
            "derived_from": [],
        }
        broker.replace_source(
            "HIDDEN_SOURCE",
            broker.source_revision("HIDDEN_SOURCE"),
            [{"id": "secret", "source": "HIDDEN_SOURCE", "text": "PRIVATE_DOCUMENT_TEXT"}],
            hidden,
        )
        public = {
            **hidden,
            "derived_from": [{"source": "HIDDEN_SOURCE", "revision": broker.source_revision("HIDDEN_SOURCE")}],
        }
        docs = [{"id": "note", "source": "public", "text": "selected evidence"}]
        broker.replace_source("public", broker.source_revision("public"), docs, public)
        client = LocalContextClient(
            broker.grant({"id": "employee", "allowed_sources": ["public"], "policy_revision": "1"})
        )
        other = LocalContextClient(broker.grant({"id": "other", "allowed_sources": ["public"], "policy_revision": "1"}))
        context = client.compile({"required": ["note"]})
        exported = export_context(client, context, expected_domain="prov-native")
        assert "PRIVATE_" not in to_json(exported, expected_domain="prov-native")
        assert "HIDDEN_SOURCE" not in to_json(exported, expected_domain="prov-native")
        if change == "revocation":
            broker.revoke("employee")
        elif change == "forgotten":
            client.forget_ticket(context["ticket"])
        elif change == "metadata":
            broker.replace_source(
                "public", broker.source_revision("public"), docs, {**public, "upstream_revision": "2"}
            )
        elif change == "foreign_ticket":
            client = other
        elif change == "domain":
            context["context"]["snapshot"]["domain"] = "forged"
        else:
            original = client.source_revision

            def revoke_during_export(source):
                value = original(source)
                broker.revoke("employee")
                return value

            client.source_revision = revoke_during_export
        with pytest.raises((LocalBrokerError, ProvError)):
            export_context(client, context, expected_domain="prov-native")
