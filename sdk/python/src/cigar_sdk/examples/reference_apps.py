"""Three synthetic reference applications; no model, credentials or external effects.

The coordinator and fixture reviewer run in the trusted application host. Agents
receive only scoped clients. Neither CIGAR nor these scripts establish employee
identity, provider authorization, semantic truth or a durable workflow engine.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Callable
from contextlib import ExitStack
from functools import partial
from pathlib import Path
from typing import Any, cast

from cigar_sdk import LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.broker_types import LocalBrokerContext, LocalBrokerSourceProvenance
from cigar_sdk.context_types import LocalDocument, LocalEdgeKind
from cigar_sdk.prov import export_context, to_json, to_turtle

BUDGET = 1024


def _provenance(revision: str = "fixture-1", *, expired: bool = False) -> LocalBrokerSourceProvenance:
    return {
        "authority": "synthetic-fixture-host",
        "upstream_revision": revision,
        "observed_at_ms": 0,
        "valid_until_ms": 1 if expired else None,
        "origin": "host",
        "derived_from": [],
    }


def _broker(domain: str, worker_path: str | None) -> LocalContextBroker:
    return LocalContextBroker(
        domain,
        worker_path=worker_path,
        timeout=10,
        graph={
            "max_documents": 32,
            "max_document_bytes": 4096,
            "max_total_bytes": 65536,
            "max_edges": 64,
            "max_edges_per_document": 8,
            "cache_entries": 32,
            "cache_text_bytes": 65536,
        },
        retention={
            "max_agents": 4,
            "max_sources": 8,
            "max_tickets": 16,
            "max_proposals": 8,
            "max_retained_bytes": 262144,
            "max_provenance_bytes": 65536,
            "max_relation_bytes": 65536,
        },
        queues={"max_agents": 4, "max_agent_jobs": 4, "max_host_jobs": 8, "max_wait_ms": 5000},
        transport={"max_connections": 32, "max_connections_per_agent": 8},
    )


def _admit(broker: LocalContextBroker, documents: list[LocalDocument]) -> None:
    for source in sorted({document["source"] for document in documents}):
        broker.replace_source(
            source,
            broker.source_revision(source),
            [document for document in documents if document["source"] == source],
            _provenance(expired=source == "obsolete"),
        )


def _client(broker: LocalContextBroker, name: str, sources: list[str]) -> LocalContextClient:
    return LocalContextClient(
        broker.grant(
            {"id": name, "allowed_sources": sources, "policy_revision": "synthetic-host-policy.v1"},
            limits={
                "max_tokens": BUDGET,
                "max_tickets": 4,
                "max_retained_bytes": 65536,
                "max_proposals": 2,
                "max_proposal_bytes": 32768,
                "max_proposal_documents": 16,
            },
            queue={"max_jobs": 2, "max_bytes": 65536},
        ),
        timeout=10,
        queue_timeout_ms=5000,
        max_pending=2,
    )


def _edge(broker: LocalContextBroker, left: LocalDocument, right: LocalDocument, kind: LocalEdgeKind) -> None:
    sources = {left["source"], right["source"]} if kind == "contradicts" else {left["source"]}
    broker.set_edge(left["id"], right["id"], kind, True, {source: broker.source_revision(source) for source in sources})


def _evidence(context: LocalBrokerContext) -> dict[str, Any]:
    snapshot = context["context"]["snapshot"]
    return {
        "blocks": snapshot["blocks"],
        "rendered": context["rendered"],
        "rendered_tokens": snapshot["stats"]["rendered_tokens"],
        "budget": BUDGET,
    }


def _failure(action: Callable[[], Any]) -> tuple[str, bool | None]:
    try:
        action()
    except LocalBrokerError as error:
        return error.code, error.dispatched
    raise RuntimeError("expected denial was not enforced")


def _denial(action: Callable[[], Any]) -> str:
    return _failure(action)[0]


def _review(
    broker: Any,
    client: Any,
    context: Any,
    claim: str,
    citations: list[str],
    target: str,
    *,
    counters: list[str] | None = None,
    reviewed: bool = True,
) -> str:
    # Host oracle reads a target fixture independent of the selected context.
    # It is intentionally deterministic; production needs a semantic reviewer.
    draft = {
        "snapshot_id": context["context"]["snapshot"]["id"],
        "claims": [{"text": claim, "citations": citations, "confidence_bps": 9900}],
    }
    submission = client.submit_answer(context["ticket"], draft)
    reviews = (
        [
            {
                "claim_key": key,
                "verdict": "supported" if claim == target else "unsupported",
                "reviewed_counterevidence": counters or [],
            }
            for key in broker.submission(context["ticket"])["review_keys"]
        ]
        if reviewed
        else []
    )
    return cast(str, broker.check_answer(context["ticket"], submission, reviews)["assessment"]["decision"])


def department(fixture: dict[str, Any], worker_path: str | None = None) -> dict[str, Any]:
    with _broker("reference-department", worker_path) as broker:
        docs = fixture["documents"]
        _admit(broker, [doc for doc in docs if doc["source"] != "obsolete"])
        _edge(broker, docs[0], docs[1], "contradicts")
        employee = _client(broker, "employee", ["handbook"])
        hr = _client(broker, "hr", ["handbook", "payroll"])
        with employee.scoped_context({"required": ["leave"], "max_tokens": BUDGET}) as context:
            evidence = _evidence(context)
            result: dict[str, Any] = {
                "evidence": evidence,
                "reviewed": _review(
                    broker,
                    employee,
                    context,
                    fixture["accepted_claim"],
                    ["leave"],
                    fixture["accepted_claim"],
                    counters=["exception"],
                ),
                "unreviewed": _review(
                    broker,
                    employee,
                    context,
                    fixture["accepted_claim"],
                    ["leave"],
                    fixture["accepted_claim"],
                    reviewed=False,
                ),
                "unsupported": _review(
                    broker, employee, context, "All contractors get paid leave.", ["leave"], fixture["accepted_claim"]
                ),
            }
            result["private_denial"] = _denial(
                lambda: employee.compile({"required": ["payroll"], "max_tokens": BUDGET})
            )
            result["expired_denial"] = _denial(
                lambda: broker.replace_source(
                    "obsolete", broker.source_revision("obsolete"), [docs[3]], _provenance(expired=True)
                )
            )
            with hr.scoped_context({"required": ["payroll"], "max_tokens": BUDGET}) as private:
                result["hr_evidence"] = _evidence(private)
            revision = broker.source_revision("handbook")
            broker.patch_source("handbook", revision, [fixture["replacement"]], [], _provenance("fixture-2"))
            result["stale_denial"] = _denial(lambda: employee.revalidate(context["ticket"]))
        with employee.scoped_context({"required": ["leave"], "max_tokens": BUDGET}) as fresh:
            result["updated_evidence"] = _evidence(fresh)
        result["revoke_applied"] = broker.revoke("employee")
        result["revoked_denial"], result["revoked_dispatched"] = _failure(
            lambda: employee.compile({"required": ["leave"], "max_tokens": BUDGET})
        )
        return result


def engineering(fixture: dict[str, Any], worker_path: str | None = None) -> dict[str, Any]:
    domain = "reference-engineering"
    with _broker(domain, worker_path) as broker:
        docs = fixture["documents"]
        _admit(broker, docs)
        _edge(broker, docs[0], docs[1], "requires")
        _edge(broker, docs[0], docs[2], "contradicts")
        agent = _client(broker, "change-reviewer", ["code", "docs"])
        with agent.scoped_context({"required": ["src/retry.ts"], "max_tokens": BUDGET}) as context:
            prov = export_context(agent, context, expected_domain=domain)
            result: dict[str, Any] = {
                "evidence": _evidence(context),
                "prov_json": to_json(prov, expected_domain=domain),
                "prov_turtle": to_turtle(prov, expected_domain=domain),
                "reviewed": _review(
                    broker,
                    agent,
                    context,
                    fixture["accepted_claim"],
                    ["src/retry.ts"],
                    fixture["accepted_claim"],
                    counters=["docs/change.md"],
                ),
                "unsupported": _review(
                    broker,
                    agent,
                    context,
                    "The current limit is nine attempts.",
                    ["src/retry.ts"],
                    fixture["accepted_claim"],
                ),
            }
            result["budget_denial"] = _denial(lambda: agent.compile({"required": ["src/retry.ts"], "max_tokens": 1}))
            expected = broker.source_revision("code")
            result["delta"] = broker.patch_source(
                "code", expected, [fixture["replacement"]], [], _provenance("fixture-2")
            )
            result["stale_denial"] = _denial(lambda: agent.revalidate(context["ticket"]))
            result["cas_denial"] = _denial(lambda: broker.patch_source("code", expected, [], [], _provenance()))
        with agent.scoped_context({"required": ["src/retry.ts"], "max_tokens": BUDGET}) as fresh:
            result["updated_evidence"] = _evidence(fresh)
        # Epochs/grants/tickets are excluded from this synthetic output journal.
        result["delta"] = {key: result["delta"][key] for key in ("inserted", "replaced", "removed", "unchanged")}
        return result


def launch(fixture: dict[str, Any], worker_path: str | None = None) -> dict[str, Any]:
    packets: list[dict[str, Any]] = []
    with ExitStack() as stack:
        brokers = [
            stack.enter_context(_broker("reference-launch-" + team, worker_path)) for team in fixture["departments"]
        ]
        clients = []
        origins = []
        for team, broker, doc in zip(fixture["departments"], brokers, fixture["documents"], strict=True):
            _admit(broker, [doc, fixture["policy"]])
            _edge(broker, doc, fixture["policy"], "requires")
            if team == "marketing":
                for source in ("reviewed-engineering", "reviewed-product"):
                    broker.replace_source(source, broker.source_revision(source), [], _provenance())
            reviewer_sources = [team, "policy"] + (
                ["reviewed-engineering", "reviewed-product"] if team == "marketing" else []
            )
            clients.append(
                (
                    _client(broker, team + "-author", [team, "policy"]),
                    _client(broker, team + "-reviewer", reviewer_sources),
                )
            )
        for index, (broker, (author, reviewer), doc) in enumerate(
            zip(brokers, clients, fixture["documents"], strict=True)
        ):
            context = stack.enter_context(author.scoped_context({"required": [doc["id"]], "max_tokens": BUDGET}))
            origins.append((author, context["ticket"], broker, doc["source"], broker.source_revision(doc["source"])))
            with reviewer.scoped_context({"required": [doc["id"]], "max_tokens": BUDGET}) as review_context:
                decision = _review(broker, reviewer, review_context, doc["text"], [doc["id"]], doc["text"])
                missing = _review(
                    broker, reviewer, review_context, doc["text"], [doc["id"]], doc["text"], reviewed=False
                )
                foreign = _denial(partial(reviewer.revalidate, context["ticket"]))
            packet = {
                "department": fixture["departments"][index],
                "claim": doc["text"],
                "evidence": _evidence(context),
                "review": decision,
                "unreviewed": missing,
                "foreign_ticket_denial": foreign,
            }
            # Application coordinator accepts only a freshly rechecked, reviewed packet.
            if decision != "release":
                raise RuntimeError("coordinator cannot accept unreviewed packet")
            author.revalidate(context["ticket"])
            packets.append(packet)
        # Deliberate cross-broker transfer: explicit host admission of reviewed text,
        # never grant/ticket forwarding. Upstream identity binds the complete packet.
        recipient = brokers[2]
        transferred = []
        for packet in packets[:2]:
            digest = hashlib.sha256(json.dumps(packet, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            source = "reviewed-" + packet["department"]
            document: LocalDocument = {
                "id": "received-" + packet["department"],
                "source": source,
                "text": packet["claim"],
            }
            recipient.replace_source(source, recipient.source_revision(source), [document], _provenance(digest))
            transferred.append(document)
        consumer = clients[2][1]
        required = ["marketing-ready"] + [doc["id"] for doc in transferred]
        with consumer.scoped_context({"required": required, "max_tokens": BUDGET}) as final:
            assembled = _evidence(final)
            consumer.revalidate(final["ticket"])
            # Release readiness is a host-owned predicate over ALL retained origins.
            for author, ticket, owner, source, revision in origins:
                author.revalidate(ticket)
                if owner.source_revision(source) != revision:
                    raise RuntimeError("coordinator source witness is stale")
            expected = brokers[0].source_revision("engineering")
            changed = cast(LocalDocument, {**fixture["documents"][0], "text": "Synthetic build 7 failed a new check."})
            brokers[0].patch_source("engineering", expected, [changed], [], _provenance("fixture-2"))
            # Recipient revalidation alone would still succeed: cross-broker invalidation
            # belongs to the coordinator. The registered source witness blocks launch.
            consumer.revalidate(final["ticket"])
            state = (
                "blocked"
                if any(owner.source_revision(source) != revision for _, _, owner, source, revision in origins)
                else "ready"
            )
            return {
                "workers": 3,
                "agents": 6,
                "packets": packets,
                "assembled": assembled,
                "initial_state": "ready",
                "after_origin_change": state,
                "external_effects": 0,
            }


def run_reference_app(name: str, fixture: dict[str, Any], *, worker_path: str | None = None) -> dict[str, Any]:
    if fixture.get("schema") != "cigar.reference-app-fixtures.v1" or name not in {
        "department",
        "engineering",
        "launch",
    }:
        raise ValueError("invalid reference fixture or application")
    action = {"department": department, "engineering": engineering, "launch": launch}[name]
    digest = hashlib.sha256(json.dumps(fixture, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {
        "schema": "cigar.reference-app-result.v1",
        "application": name,
        "runtime": "python",
        "fixture_sha256": digest,
        "result": action(fixture[name], worker_path),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", choices=["department", "engineering", "launch"])
    parser.add_argument("--fixture", type=Path, required=True)
    arguments = parser.parse_args()
    payload = arguments.fixture.read_bytes()
    if len(payload) > 65536:
        raise ValueError("fixture exceeds limit")
    print(json.dumps(run_reference_app(arguments.application, json.loads(payload)), sort_keys=True))


if __name__ == "__main__":
    main()
