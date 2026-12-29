"""Bounded explicit-input preparation; the host owns admission and authorization."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Literal, TypedDict

from cigar_sdk.broker import LocalContextBroker
from cigar_sdk.broker_types import LocalBrokerSourceProvenance
from cigar_sdk.context import LocalContextError
from cigar_sdk.context_types import LocalDocument

_JSONL_ERRORS = (ValueError, TypeError, RecursionError)
_MAX_BYTES = 1024 * 1024
_MAX_DOCUMENTS = 4096
_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")


class PreparedSource(TypedDict):
    schema: Literal["cigar.prepared-source.v1"]
    source: str
    content_sha256: str
    parser: str
    documents: list[LocalDocument]
    provenance: LocalBrokerSourceProvenance


def _text_bytes(value: str) -> bytes:
    if not isinstance(value, str):
        raise LocalContextError("InvalidInput")
    if len(value) > _MAX_BYTES:
        raise LocalContextError("LimitExceeded")
    try:
        data = value.encode("utf-8", errors="strict")
    except UnicodeError:
        raise LocalContextError("InvalidInput") from None
    if len(data) > _MAX_BYTES:
        raise LocalContextError("LimitExceeded")
    if "\r" in value.replace("\r\n", ""):
        raise LocalContextError("InvalidInput")
    return data


def _source(source: str, provenance: LocalBrokerSourceProvenance) -> None:
    if not isinstance(source, str) or not source or len(_text_bytes(source)) > 4096:
        raise LocalContextError("InvalidInput")
    # Only a host declaration can supply these values. Record data never supplies them.
    if provenance.get("origin") != "host":
        raise LocalContextError("InvalidInput")


def markdown_boundaries(text: str, start_line: int = 1) -> list[int]:
    """Heading boundaries outside fenced code; preserves preamble and exact LF lines."""
    _text_bytes(text)
    if type(start_line) is not int or not 1 <= start_line <= 2**53 - 1:
        raise LocalContextError("InvalidInput")
    fence: tuple[str, int] | None = None
    headings: list[int] = []
    for offset, line in enumerate(text.split("\n")):
        stripped = line.removesuffix("\r")
        match = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", stripped)
        if match:
            marker, tail = match.groups()
            if fence is None:
                if marker[0] != "`" or "`" not in tail:
                    fence = (marker[0], len(marker))
            elif marker[0] == fence[0] and len(marker) >= fence[1] and not tail.strip():
                fence = None
            continue
        if fence is None and re.match(r"^ {0,3}#{1,6}(?:[ \t]+|$)", stripped):
            headings.append(start_line + offset)
    # The first heading stays with the preamble, mirroring existing syntax ingestion.
    starts = headings[1:]
    if len(starts) >= _MAX_DOCUMENTS or (starts and starts[-1] > 2**53 - 1):
        raise LocalContextError("LimitExceeded")
    return starts


def prepare_text(
    broker: LocalContextBroker,
    document: LocalDocument,
    provenance: LocalBrokerSourceProvenance,
    *,
    parser: Literal["markdown-headings.v1", "explicit-lines.v1"],
    starts: list[int] | None = None,
) -> PreparedSource:
    """Partition explicit Markdown/code through the native citation-preserving helper."""
    data = _text_bytes(document["text"])
    _source(document["source"], provenance)
    start = document.get("start_line", 1)
    if type(start) is not int or not 1 <= start <= 2**53 - 1 or start + document["text"].count("\n") > 2**53 - 1:
        raise LocalContextError("InvalidInput")
    if parser == "markdown-headings.v1":
        if starts is not None:
            raise LocalContextError("InvalidInput")
        boundaries = markdown_boundaries(document["text"], document.get("start_line", 1))
    elif parser == "explicit-lines.v1" and starts is not None:
        boundaries = starts
    else:
        raise LocalContextError("InvalidInput")
    if len(boundaries) >= _MAX_DOCUMENTS:
        raise LocalContextError("LimitExceeded")
    documents = broker.chunks_at_lines(document, boundaries)
    return {
        "schema": "cigar.prepared-source.v1",
        "source": document["source"],
        "content_sha256": hashlib.sha256(data).hexdigest(),
        "parser": parser,
        "documents": documents,
        "provenance": provenance,
    }


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate")
        result[key] = value
    return result


def prepare_jsonl(
    text: str,
    *,
    source: str,
    provenance: LocalBrokerSourceProvenance,
) -> PreparedSource:
    """Strict normalized JSONL: {id,text,start_line}; source/provenance are host inputs."""
    data = _text_bytes(text)
    _source(source, provenance)
    documents: list[LocalDocument] = []
    seen: set[str] = set()
    for line in text.split("\n"):
        if not line.strip():
            continue
        if len(documents) >= _MAX_DOCUMENTS:
            raise LocalContextError("LimitExceeded")
        try:
            record = json.loads(line, object_pairs_hook=_unique_object)
            if not isinstance(record, dict) or set(record) != {"id", "text", "start_line"}:
                raise ValueError("shape")
            identifier, content, start = record["id"], record["text"], record["start_line"]
            if not isinstance(identifier, str) or not _ID.fullmatch(identifier) or identifier in seen:
                raise ValueError("id")
            if type(start) is not int or not 1 <= start <= 2**53 - 1:
                raise ValueError("line")
            _text_bytes(content)
            if start + content.count("\n") > 2**53 - 1:
                raise ValueError("overflow")
        except _JSONL_ERRORS:
            raise LocalContextError("InvalidInput") from None
        seen.add(identifier)
        documents.append({"id": identifier, "source": source, "start_line": start, "text": content})
    return {
        "schema": "cigar.prepared-source.v1",
        "source": source,
        "content_sha256": hashlib.sha256(data).hexdigest(),
        "parser": "normalized-jsonl.v1",
        "documents": documents,
        "provenance": provenance,
    }


def freshness(provenance: LocalBrokerSourceProvenance, now_ms: int) -> Literal["fresh", "expired", "unknown"]:
    """Host-declared wall freshness only; neither grants nor recovery authority are inferred."""
    observed, until = provenance.get("observed_at_ms"), provenance.get("valid_until_ms")
    if (
        type(now_ms) is not int
        or not 0 <= now_ms <= 2**53 - 1
        or type(observed) is not int
        or not 0 <= observed <= 2**53 - 1
        or now_ms < observed
    ):
        return "unknown"
    if until is None:
        return "unknown"
    if type(until) is not int or not observed < until <= 2**53 - 1:
        return "unknown"
    return "expired" if now_ms >= until else "fresh"
