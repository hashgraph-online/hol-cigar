"""Independent tiny-corpus lexical ordering, isolation and boundary fixtures."""

import pytest

from cigar_sdk import LocalContextError
from cigar_sdk.retrieval import lexical_candidates


def docs():
    return [
        {"id": "a", "source": "shared", "text": "alpha alpha alpha"},
        {"id": "b", "source": "shared", "text": "alpha beta"},
        {"id": "c", "source": "shared", "text": "beta unrelated alpha"},
    ]


def test_bm25_length_frequency_order_and_limit():
    report = lexical_candidates("alpha", docs(), allowed_sources=["shared"])
    assert report["candidates"] == ["a", "b", "c"]
    assert report["indexed_documents"] == 3
    assert report["indexed_bytes"] == sum(len(value["text"].encode()) for value in docs())
    assert lexical_candidates("alpha", docs(), allowed_sources=["shared"], max_candidates=2)["candidates"] == ["a", "b"]


def test_denied_data_never_affects_statistics_or_is_parsed():
    baseline = lexical_candidates("alpha", docs(), allowed_sources=["shared"])
    denied = [{"id": "a", "source": "private", "text": "alpha " * 100}, {"source": "private", "text": None}]
    assert lexical_candidates("alpha", docs() + denied, allowed_sources=["shared"]) == baseline
    assert lexical_candidates("alpha", docs(), allowed_sources=[])["candidates"] == []


def test_deterministic_ties_empty_corpus_and_ascii_profile():
    tied = [{"id": "z", "source": "s", "text": "same evidence"}, {"id": "a", "source": "s", "text": "same evidence"}]
    assert lexical_candidates("same", tied, allowed_sources=["s"])["candidates"] == ["a", "z"]
    assert lexical_candidates("same", list(reversed(tied)), allowed_sources=["s"])["candidates"] == ["a", "z"]
    assert lexical_candidates("same", [], allowed_sources=["s"])["indexed_documents"] == 0
    assert lexical_candidates("λ", tied, allowed_sources=["s"])["candidates"] == []


def test_invalid_and_bounded_inputs_have_no_content_echo():
    for query, documents, sources, limit in [
        ("x" * 8193, docs(), ["shared"], 256),
        ("alpha", [{"id": "private", "source": "s", "text": "x" * 1048577}], ["s"], 256),
        ("alpha", [*docs(), docs()[0]], ["shared"], 256),
        ("alpha", docs(), ["shared"], True),
        ("alpha", [{"id": "private", "source": "s", "text": "\ud800"}], ["s"], 256),
    ]:
        with pytest.raises(LocalContextError) as error:
            lexical_candidates(query, documents, allowed_sources=sources, max_candidates=limit)
        assert "private" not in str(error.value)
