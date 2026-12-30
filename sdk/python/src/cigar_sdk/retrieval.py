"""Optional bounded offline lexical ranks; the application supplies authorized inputs."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import TypedDict

from cigar_sdk.context import LocalContextError
from cigar_sdk.context_types import LocalDocument

_TERM = re.compile(r"[A-Za-z0-9_]+")
_MAX_BYTES = 64 * 1024 * 1024
_MAX_TERMS = 2_000_000


class LexicalCandidates(TypedDict):
    schema: str
    tokenizer: str
    candidates: list[str]
    indexed_documents: int
    indexed_bytes: int


def _bytes(text: str, maximum: int) -> bytes:
    if not isinstance(text, str):
        raise LocalContextError("InvalidInput")
    if len(text) > maximum:
        raise LocalContextError("LimitExceeded")
    try:
        value = text.encode("utf-8")
    except UnicodeError:
        raise LocalContextError("InvalidInput") from None
    if len(value) > maximum:
        raise LocalContextError("LimitExceeded")
    return value


def lexical_candidates(
    query: str,
    documents: list[LocalDocument],
    *,
    allowed_sources: list[str],
    max_candidates: int = 256,
) -> LexicalCandidates:
    """BM25 k1=1.2/b=0.75, authorized statistics, ASCII words, deterministic score bins.

    No graph/credential lookup or embedding call occurs. Supply only host-authorized
    data and pass returned IDs through the negotiated selector's authorization again.
    """
    _bytes(query, 8192)
    if type(max_candidates) is not int or not 1 <= max_candidates <= 4096:
        raise LocalContextError("InvalidInput")
    if not isinstance(documents, list) or len(documents) > 100_000:
        raise LocalContextError("LimitExceeded")
    if not isinstance(allowed_sources, list) or len(allowed_sources) > 4096:
        raise LocalContextError("LimitExceeded")
    if any(not isinstance(source, str) or not source or len(_bytes(source, 4096)) > 4096 for source in allowed_sources):
        raise LocalContextError("InvalidInput")
    allowed = set(allowed_sources)
    terms = sorted({match.group().lower() for match in _TERM.finditer(query)})
    if len(terms) > 64:
        raise LocalContextError("LimitExceeded")
    corpus: list[tuple[str, Counter[str], int]] = []
    seen: set[str] = set()
    frequencies: Counter[str] = Counter()
    total_bytes = total_terms = 0
    for document in documents:
        if not isinstance(document, dict) or not isinstance(document.get("source"), str):
            raise LocalContextError("InvalidInput")
        # Filter before reading text/ID, tokenizing, or affecting corpus statistics.
        if document["source"] not in allowed:
            continue
        identifier = document.get("id")
        if (
            not isinstance(identifier, str)
            or not 1 <= len(identifier) <= 128
            or any(not 33 <= ord(char) <= 126 for char in identifier)
            or identifier in seen
        ):
            raise LocalContextError("InvalidInput")
        text = document.get("text")
        if not isinstance(text, str):
            raise LocalContextError("InvalidInput")
        total_bytes += len(_bytes(text, 1024 * 1024))
        if total_bytes > _MAX_BYTES:
            raise LocalContextError("LimitExceeded")
        counts: Counter[str] = Counter()
        length = 0
        for match in _TERM.finditer(text):
            length += 1
            total_terms += 1
            if total_terms > _MAX_TERMS:
                raise LocalContextError("LimitExceeded")
            term = match.group().lower()
            if term in terms:
                counts[term] += 1
        seen.add(identifier)
        frequencies.update(counts.keys())
        corpus.append((identifier, counts, length))
    n = len(corpus)
    average = total_terms / n if n else 0
    ranks: list[tuple[int, str]] = []
    for identifier, counts, length in corpus:
        score = 0.0
        for term in terms:
            frequency = counts[term]
            if frequency:
                inverse = math.log(1 + (n - frequencies[term] + 0.5) / (frequencies[term] + 0.5))
                score += inverse * frequency * 2.2 / (frequency + 1.2 * (0.25 + 0.75 * length / average))
        if score > 0:
            ranks.append((-math.floor(score * 1_000_000_000 + 0.5), identifier))
    ranks.sort()
    return {
        "schema": "cigar.lexical-candidates.v1",
        "tokenizer": "ascii-words.v1",
        "candidates": [identifier for _, identifier in ranks[:max_candidates]],
        "indexed_documents": n,
        "indexed_bytes": total_bytes,
    }
