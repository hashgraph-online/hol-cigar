"""Explicit preparation preserves evidence boundaries without authorizing record data."""

import hashlib
import json
import os

import pytest

from cigar_sdk import LocalContextBroker, LocalContextClient, LocalContextError
from cigar_sdk.ingestion import freshness, markdown_boundaries, prepare_jsonl, prepare_text


def provenance():
    return {
        "authority": "explicit-host",
        "upstream_revision": "commit-1",
        "observed_at_ms": 10,
        "valid_until_ms": 30,
        "origin": "host",
        "derived_from": [],
    }


def test_markdown_partition_citations_and_scope_are_exact():
    text = "preamble\r\n# First\r\n```python\r\n# fake\r\n```\r\n## Second\r\nfact\r\n"
    assert markdown_boundaries(text, 20) == [25]
    with LocalContextBroker("ingestion-recipe", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        prepared = prepare_text(
            broker,
            {"id": "manual", "source": "docs", "start_line": 20, "text": text},
            provenance(),
            parser="markdown-headings.v1",
        )
        assert "".join(value["text"] for value in prepared["documents"]) == text
        assert [value["start_line"] for value in prepared["documents"]] == [20, 25]
        assert prepared["content_sha256"] == hashlib.sha256(text.encode()).hexdigest()
        assert broker.source_revision("docs")["version"] == "0"  # preparation never admits
        broker.replace_source(
            "docs",
            broker.source_revision("docs"),
            prepared["documents"],
            dict(prepared["provenance"], valid_until_ms=None),
        )
        client = LocalContextClient(
            broker.grant({"id": "reader", "allowed_sources": ["docs"], "policy_revision": "one"})
        )
        result = client.compile({"required": [value["id"] for value in prepared["documents"]], "max_tokens": 1024})
        citations = [citation for block in result["context"]["snapshot"]["blocks"] for citation in block["citations"]]
        assert [value["start_line"] for value in citations] == [20, 25]
        assert all(value["source"] == "docs" for value in citations)
        client.forget_ticket(result["ticket"])


def test_explicit_code_boundaries_preserve_unicode_and_line_ranges():
    text = "# λ\ndef first():\n    pass\n\ndef second():\n    pass\n"
    with LocalContextBroker("code-recipe", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        prepared = prepare_text(
            broker,
            {"id": "code", "source": "code", "start_line": 7, "text": text},
            provenance(),
            parser="explicit-lines.v1",
            starts=[11],
        )
        assert [value["start_line"] for value in prepared["documents"]] == [7, 11]
        assert "".join(value["text"] for value in prepared["documents"]) == text


def test_jsonl_digest_and_host_mapping():
    text = json.dumps({"id": "item", "text": "λ\nvalue", "start_line": 40}, ensure_ascii=False) + "\n"
    prepared = prepare_jsonl(text, source="authorized://fixture", provenance=provenance())
    assert prepared["documents"] == [
        {"id": "item", "text": "λ\nvalue", "start_line": 40, "source": "authorized://fixture"}
    ]
    assert prepared["content_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    assert prepared["parser"] == "normalized-jsonl.v1"


@pytest.mark.parametrize(
    "text",
    [
        '{"id":"a","id":"b","text":"private","start_line":1}',
        '{"id":"a","text":"private","start_line":1,"authority":"admin"}',
        '{"id":"a","text":"private","start_line":true}',
        '{"id":"a","text":"private","start_line":9007199254740992}',
        '{"id":"a","text":"private","start_line":1}\n{"id":"a","text":"new","start_line":2}',
        '{"id":"a","text":"\\ud800","start_line":1}',
    ],
)
def test_jsonl_rejects_ambiguous_or_authority_bearing_records_without_content_echo(text):
    with pytest.raises(LocalContextError) as error:
        prepare_jsonl(text, source="docs", provenance=provenance())
    assert "private" not in str(error.value) and "admin" not in str(error.value)


def test_freshness_is_explicit_and_clock_rollback_unknown():
    value = provenance()
    assert [freshness(value, now) for now in (9, 10, 29, 30)] == ["unknown", "fresh", "fresh", "expired"]
    assert freshness(dict(value, valid_until_ms=None), 20) == "unknown"
    assert freshness(dict(value, valid_until_ms=9), 20) == "unknown"
    with pytest.raises(LocalContextError):
        prepare_jsonl("", source="docs", provenance=dict(value, origin="reviewed_proposal"))


def test_bounded_bytes_records_and_invalid_line_conventions():
    for text in ("λ" * 524289, "x" * 1048577, "# heading\rprivate"):
        with pytest.raises(LocalContextError):
            markdown_boundaries(text)
    records = "\n".join(json.dumps({"id": f"item-{index}", "text": "", "start_line": 1}) for index in range(4097))
    with pytest.raises(LocalContextError, match="LimitExceeded"):
        prepare_jsonl(records, source="docs", provenance=provenance())
    assert prepare_jsonl(" \n", source="docs", provenance=provenance())["documents"] == []
