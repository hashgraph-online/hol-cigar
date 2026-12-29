"""Optional bounded PROV mapping. Import never grants authority or admits data.

Exports read existing native APIs. Document IDs/labels are redacted by default;
digests are correlation identifiers, not anonymization or authenticity proofs.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .broker import LocalContextBroker, LocalContextClient
    from .broker_types import LocalBrokerContext

_PROV_INPUT_ERRORS = (UnicodeError, TypeError, ValueError, RecursionError, json.JSONDecodeError)
PROFILE = "cigar.prov.v1"
PREFIXES = {
    "prov": "http://www.w3.org/ns/prov#",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
    "cigar": "https://hashgraph-online.github.io/hol-cigar/ns/prov/v1#",
    "record": "urn:cigar:prov:v1:",
}
SECTIONS = ("entity", "activity", "agent", "used", "wasGeneratedBy", "wasDerivedFrom", "wasAssociatedWith")
RELATIONS = {
    "used": {"prov:activity": "activity", "prov:entity": "entity"},
    "wasGeneratedBy": {"prov:entity": "entity", "prov:activity": "activity"},
    "wasDerivedFrom": {"prov:generatedEntity": "entity", "prov:usedEntity": "entity"},
    "wasAssociatedWith": {"prov:activity": "activity", "prov:agent": "agent"},
}
KINDS = {
    "entity": {"cigar:SourceRevision", "cigar:EvidenceRange", "cigar:CompiledContext"},
    "activity": {"cigar:SourceAdmission", "cigar:ContextCompilation"},
    "agent": {"cigar:DeclaredAuthority", "cigar:DeclaredActor", "prov:SoftwareAgent"},
}
DIGEST_FIELDS = {
    "domainDigest",
    "sourceDigest",
    "epochDigest",
    "nodeDigest",
    "documentDigest",
    "snapshotDigest",
    "upstreamRevisionDigest",
}
ASSERTIONS = {
    "native-checked-selection",
    "host-admitted-metadata",
    "application-declared",
    "software-identity-declared",
}
FIELDS = {
    "cigar:SourceRevision": {"sourceDigest", "epochDigest", "version", "lineageIncomplete"},
    "cigar:EvidenceRange": {"nodeDigest", "sourceDigest", "documentDigest", "startLine", "endLine"},
    "cigar:CompiledContext": {"snapshotDigest", "lineageIncomplete"},
    "cigar:SourceAdmission": {"observedAtTime"},
    "cigar:ContextCompilation": set(),
    "cigar:DeclaredAuthority": set(),
    "cigar:DeclaredActor": set(),
    "prov:SoftwareAgent": set(),
}
OPTIONAL_FIELDS = {
    "cigar:SourceRevision": {"upstreamRevisionDigest", "origin"},
    "cigar:SourceAdmission": {"validUntilTime"},
}
MAX_BYTES = 4 * 1024**2
MAX_RECORDS = 4096
MAX_SOURCES = 256
MAX_CITATIONS = 512
MAX_SAFE_INTEGER = 2**53 - 1
HEX = re.compile(r"[0-9a-f]{64}\Z")
IDENTIFIER = re.compile(r"record:[a-z]+_[0-9a-f]{64}\Z")
RELATION_ID = re.compile(r"_:r_[0-9a-f]{64}\Z")


class ProvError(ValueError):
    """Content-free invalid input, quota or inconsistent native-view error."""


def _require(condition: bool, code: str = "InvalidProvInput") -> None:
    if not condition:
        raise ProvError(code)


def _text(value: Any) -> str:
    _require(type(value) is str and bool(value))
    try:
        _require(len(value.encode("utf-8")) <= 1024)
    except UnicodeError:
        raise ProvError("InvalidProvInput") from None
    _require(all(ord(c) >= 32 or c in "\n\r\t" for c in value))
    return str(value)


def _integer(value: Any, minimum: int = 0) -> int:
    _require(type(value) is int and minimum <= value <= MAX_SAFE_INTEGER)
    return int(value)


def _encoded(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _digest(value: Any) -> str:
    return hashlib.sha256(_encoded(value).encode("utf-8")).hexdigest()


def _id(domain: str, kind: str, *parts: Any) -> str:
    return f"record:{kind}_{_digest([PROFILE, domain, kind, *parts])}"


def _new() -> dict[str, Any]:
    return {"prefix": dict(PREFIXES), **{section: {} for section in SECTIONS}}


def _attrs(domain: str, kind: str, assertion: str, **values: Any) -> dict[str, Any]:
    return {
        "prov:type": {"$": kind, "type": "xsd:QName"},
        "cigar:profile": PROFILE,
        "cigar:domainDigest": _digest(domain),
        "cigar:assertion": assertion,
        **{f"cigar:{key}": value for key, value in values.items()},
    }


def _put(document: dict[str, Any], section: str, identity: str, attrs: dict[str, Any]) -> None:
    _require(identity not in document[section] or document[section][identity] == attrs, "InconsistentProvView")
    document[section][identity] = attrs
    _require(sum(len(document[s]) for s in SECTIONS) <= MAX_RECORDS, "ProvLimitExceeded")


def _link(document: dict[str, Any], section: str, **targets: str) -> None:
    attrs = {f"prov:{key}": value for key, value in targets.items()}
    _put(document, section, "_:r_" + _digest([section, attrs]), attrs)


def _revision(value: Any) -> dict[str, str]:
    _require(type(value) is dict and set(value) == {"epoch", "version"})
    epoch, version = _text(value["epoch"]), value["version"]
    _require(
        type(version) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", version) is not None and int(version) <= 2**64 - 1
    )
    return {"epoch": epoch, "version": str(version)}


def _source(
    document: dict[str, Any], domain: str, source: str, revision: dict[str, str], assertion: str, include_labels: bool
) -> str:
    identity = _id(domain, "source", source, revision)
    attrs = _attrs(
        domain,
        "cigar:SourceRevision",
        assertion,
        sourceDigest=_digest(source),
        epochDigest=_digest(revision["epoch"]),
        version=revision["version"],
        lineageIncomplete=assertion == "native-checked-selection",
    )
    if include_labels:
        attrs["prov:label"] = source
    _put(document, "entity", identity, attrs)
    return identity


def _agent(document: dict[str, Any], domain: str, actor: str, kind: str, assertion: str, include_labels: bool) -> str:
    identity = _id(domain, "agent", kind, actor)
    attrs = _attrs(domain, kind, assertion)
    if include_labels:
        attrs["prov:label"] = actor
    _put(document, "agent", identity, attrs)
    return identity


def export_context(
    client: LocalContextClient,
    context: LocalBrokerContext,
    *,
    expected_domain: str,
    declared_actor: str | None = None,
    include_labels: bool = False,
) -> dict[str, Any]:
    """Read current ticket-selected citations; never request privileged host lineage.

    Authority is rechecked at the end. Revocation after return cannot erase an
    exported copy. Domain/actor labels remain application declarations.
    """
    domain = _text(expected_domain)
    _require(type(include_labels) is bool)
    if declared_actor is not None:
        _text(declared_actor)
    snapshot = context["context"]["snapshot"]
    _require(snapshot["domain"] == domain, "ProvDomainMismatch")
    ticket, snapshot_id = _text(context["ticket"]), _text(snapshot["id"])
    trace = client.explain(ticket)
    _require(
        trace["snapshot_id"] == snapshot_id and trace["tokenizer"] == snapshot["tokenizer"], "InconsistentProvView"
    )
    selected: set[str] = set()
    for step in trace["steps"]:
        for node in step["added_ids"]:
            selected.add(_text(node))
            _require(len(selected) <= MAX_CITATIONS, "ProvLimitExceeded")
    document = _new()
    compilation, result = _id(domain, "compile", snapshot_id), _id(domain, "context", snapshot_id)
    _put(document, "activity", compilation, _attrs(domain, "cigar:ContextCompilation", "native-checked-selection"))
    _put(
        document,
        "entity",
        result,
        _attrs(
            domain,
            "cigar:CompiledContext",
            "native-checked-selection",
            snapshotDigest=_digest(snapshot_id),
            lineageIncomplete=True,
        ),
    )
    _link(document, "wasGeneratedBy", entity=result, activity=compilation)
    compiler = _agent(
        document, domain, "cigar.context-compiler", "prov:SoftwareAgent", "software-identity-declared", include_labels
    )
    _link(document, "wasAssociatedWith", activity=compilation, agent=compiler)
    if declared_actor is not None:
        actor = _agent(document, domain, declared_actor, "cigar:DeclaredActor", "application-declared", include_labels)
        _link(document, "wasAssociatedWith", activity=compilation, agent=actor)
    sources: dict[str, str] = {}
    count = 0
    for node in sorted(selected):
        citations = client.citations(ticket, node)
        _require(type(citations) is list and bool(citations), "InconsistentProvView")
        for citation in citations:
            count += 1
            _require(count <= MAX_CITATIONS, "ProvLimitExceeded")
            _require(set(citation) == {"node_id", "source", "document_digest", "start_line", "end_line"})
            source = _text(citation["source"])
            _require(citation["node_id"] == node and HEX.fullmatch(citation["document_digest"]) is not None)
            start, end = _integer(citation["start_line"], 1), _integer(citation["end_line"], 1)
            _require(end >= start)
            if source not in sources:
                _require(len(sources) < MAX_SOURCES, "ProvLimitExceeded")
                revision = _revision(client.source_revision(source))
                sources[source] = _source(
                    document, domain, source, revision, "native-checked-selection", include_labels
                )
            identity = _id(domain, "document", node, citation["document_digest"], start, end, sources[source])
            attrs = _attrs(
                domain,
                "cigar:EvidenceRange",
                "native-checked-selection",
                nodeDigest=_digest(node),
                sourceDigest=_digest(source),
                documentDigest=citation["document_digest"],
                startLine=start,
                endLine=end,
            )
            if include_labels:
                attrs["prov:label"] = node
            _put(document, "entity", identity, attrs)
            _link(document, "wasDerivedFrom", generatedEntity=identity, usedEntity=sources[source])
            _link(document, "used", activity=compilation, entity=identity)
            _link(document, "wasDerivedFrom", generatedEntity=result, usedEntity=identity)
    final = client.explain(ticket)
    _require(
        final["snapshot_id"] == trace["snapshot_id"]
        and final["steps"] == trace["steps"]
        and final["tokenizer"] == trace["tokenizer"],
        "InconsistentProvView",
    )
    to_json(document, expected_domain=domain)
    return document


def _time(milliseconds: Any) -> dict[str, str]:
    value = _integer(milliseconds)
    _require(value <= 253402300799999)
    return {
        "$": datetime.fromtimestamp(value // 1000, UTC)
        .replace(microsecond=value % 1000 * 1000)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z"),
        "type": "xsd:dateTime",
    }


def export_sources(
    broker: LocalContextBroker, sources: Iterable[str], *, declared_domain: str, include_labels: bool = False
) -> dict[str, Any]:
    """Privileged host-only export of explicitly named revisions and admitted metadata.

    Hidden/unselected or unavailable historical dependency targets are omitted,
    never hashed into disclosure or rebound to a current but different revision.
    """
    domain = _text(declared_domain)
    _require(type(include_labels) is bool)
    selected: set[str] = set()
    _require(not isinstance(sources, (str, bytes)))
    for source in sources:
        source = _text(source)
        _require(source not in selected)
        selected.add(source)
        _require(len(selected) <= MAX_SOURCES, "ProvLimitExceeded")
    _require(bool(selected))
    document, revisions, records, entities = _new(), {}, {}, {}
    for source in sorted(selected):
        revision = _revision(broker.source_revision(source))
        provenance = broker.provenance(source)
        if provenance is None:
            raise ProvError("ProvUnavailable")
        revisions[source], records[source] = revision, provenance
        entity = _source(document, domain, source, revision, "host-admitted-metadata", include_labels)
        entities[source] = entity
        document["entity"][entity]["cigar:upstreamRevisionDigest"] = _digest(_text(provenance["upstream_revision"]))
        document["entity"][entity]["cigar:origin"] = provenance["origin"]
        admission = _id(domain, "admit", source, revision)
        attrs = _attrs(
            domain,
            "cigar:SourceAdmission",
            "host-admitted-metadata",
            observedAtTime=_time(provenance["observed_at_ms"]),
        )
        if provenance["valid_until_ms"] is not None:
            attrs["cigar:validUntilTime"] = _time(provenance["valid_until_ms"])
        _put(document, "activity", admission, attrs)
        authority = _agent(
            document,
            domain,
            _text(provenance["authority"]),
            "cigar:DeclaredAuthority",
            "host-admitted-metadata",
            include_labels,
        )
        _link(document, "wasGeneratedBy", entity=entity, activity=admission)
        _link(document, "wasAssociatedWith", activity=admission, agent=authority)
    incomplete = False
    for source, provenance in records.items():
        _require(type(provenance["derived_from"]) is list and len(provenance["derived_from"]) <= 32)
        for dependency in provenance["derived_from"]:
            target = _text(dependency["source"])
            revision = _revision(dependency["revision"])
            if target not in entities or revisions[target] != revision:
                incomplete = True
                continue
            _link(document, "wasDerivedFrom", generatedEntity=entities[source], usedEntity=entities[target])
            _link(document, "used", activity=_id(domain, "admit", source, revisions[source]), entity=entities[target])
    if incomplete:
        for attrs in document["entity"].values():
            attrs["cigar:lineageIncomplete"] = True
    for source, revision in revisions.items():
        _require(_revision(broker.source_revision(source)) == revision, "InconsistentProvView")
    to_json(document, expected_domain=domain)
    return document


def _validate(document: Any, expected_domain: str) -> None:
    _require(type(document) is dict and set(document) == {"prefix", *SECTIONS})
    _require(document["prefix"] == PREFIXES)
    domain_digest = _digest(_text(expected_domain))
    total = 0
    for section in SECTIONS:
        values = document[section]
        _require(type(values) is dict)
        total += len(values)
        _require(total <= MAX_RECORDS, "ProvLimitExceeded")
        for identity, attrs in values.items():
            pattern = RELATION_ID if section in RELATIONS else IDENTIFIER
            _require(type(identity) is str and pattern.fullmatch(identity) is not None)
            _require(type(attrs) is dict)
            if section in RELATIONS:
                targets = RELATIONS[section]
                _require(set(attrs) == set(targets))
                for predicate, target_section in targets.items():
                    target = attrs[predicate]
                    _require(type(target) is str and target in document[target_section], "DanglingProvRelation")
                continue
            common = {"prov:type", "cigar:profile", "cigar:domainDigest", "cigar:assertion"}
            allowed = common | {
                "prov:label",
                "cigar:lineageIncomplete",
                "cigar:version",
                "cigar:startLine",
                "cigar:endLine",
                "cigar:observedAtTime",
                "cigar:validUntilTime",
                "cigar:origin",
            }
            allowed |= {"cigar:" + name for name in DIGEST_FIELDS}
            _require(common <= set(attrs) <= allowed)
            kind = attrs["prov:type"]
            _require(
                type(kind) is dict
                and set(kind) == {"$", "type"}
                and kind["type"] == "xsd:QName"
                and type(kind["$"]) is str
                and kind["$"] in KINDS[section]
            )
            required = {"cigar:" + field for field in FIELDS[kind["$"]]}
            optional = {"cigar:" + field for field in OPTIONAL_FIELDS.get(kind["$"], set())}
            _require(common | required <= set(attrs) <= common | required | optional | {"prov:label"})
            _require(attrs["cigar:profile"] == PROFILE)
            _require(attrs["cigar:domainDigest"] == domain_digest, "ProvDomainMismatch")
            _require(type(attrs["cigar:assertion"]) is str and attrs["cigar:assertion"] in ASSERTIONS)
            for key, value in attrs.items():
                if key == "prov:type":
                    continue
                if key in {"cigar:" + name for name in DIGEST_FIELDS}:
                    _require(type(value) is str and HEX.fullmatch(value) is not None)
                elif key == "cigar:lineageIncomplete":
                    _require(type(value) is bool)
                elif key in {"cigar:startLine", "cigar:endLine"}:
                    _integer(value, 1)
                elif key == "cigar:version":
                    _revision({"epoch": "validation", "version": value})
                elif key in {"cigar:observedAtTime", "cigar:validUntilTime"}:
                    _require(type(value) is dict and set(value) == {"$", "type"} and value["type"] == "xsd:dateTime")
                    _require(
                        type(value["$"]) is str
                        and re.fullmatch(
                            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value["$"]
                        )
                        is not None
                    )
                    try:
                        datetime.fromisoformat(value["$"])
                    except ValueError:
                        raise ProvError("InvalidProvInput") from None
                else:
                    _text(value)
            if "cigar:startLine" in attrs or "cigar:endLine" in attrs:
                _require(
                    "cigar:startLine" in attrs
                    and "cigar:endLine" in attrs
                    and attrs["cigar:startLine"] <= attrs["cigar:endLine"]
                )
            if "cigar:origin" in attrs:
                _require(attrs["cigar:origin"] in ("host", "reviewed_proposal"))
    _require(total > 0)


def to_json(document: dict[str, Any], *, expected_domain: str) -> str:
    """Canonical supported PROV-JSON; extensions carry declarations, not grants."""
    _validate(document, expected_domain)
    result = _encoded(document) + "\n"
    _require(len(result.encode("utf-8")) <= MAX_BYTES, "ProvLimitExceeded")
    return result


def parse_json(payload: str | bytes, *, expected_domain: str) -> dict[str, Any]:
    """Parse only this bounded profile as untrusted data. No authority import."""
    _require(type(payload) in (str, bytes))
    try:
        data = payload.encode("utf-8") if isinstance(payload, str) else payload
        _require(len(data) <= MAX_BYTES, "ProvLimitExceeded")

        def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, item in pairs:
                _require(key not in value)
                value[key] = item
            return value

        def nonfinite(_: str) -> None:
            raise ProvError("InvalidProvInput")

        document = json.loads(data.decode("utf-8"), object_pairs_hook=members, parse_constant=nonfinite)
        _validate(document, expected_domain)
    except ProvError:
        raise
    except _PROV_INPUT_ERRORS:
        raise ProvError("InvalidProvInput") from None
    return dict(document)


def to_turtle(document: dict[str, Any], *, expected_domain: str) -> str:
    """PROV-O RDF/Turtle. Unqualified edges do not preserve JSON relation IDs."""
    _validate(document, expected_domain)
    to_json(document, expected_domain=expected_domain)
    lines = [f"@prefix {prefix}: <{namespace}> ." for prefix, namespace in sorted(PREFIXES.items())]
    lines.append("")
    for section in ("entity", "activity", "agent"):
        for identity, attrs in sorted(document[section].items()):
            lines.append(f"{identity} a prov:{section.title()} .")
            for predicate, value in sorted(attrs.items()):
                if predicate == "prov:type":
                    predicate, rendered = "a", value["$"]
                elif isinstance(value, dict):
                    rendered = json.dumps(value["$"], ensure_ascii=False) + "^^" + value["type"]
                elif type(value) is bool:
                    rendered = "true" if value else "false"
                elif type(value) is int:
                    rendered = str(value)
                else:
                    rendered = json.dumps(value, ensure_ascii=False)
                lines.append(f"{identity} {predicate} {rendered} .")
    mapping = {
        "used": ("prov:activity", "prov:used", "prov:entity"),
        "wasGeneratedBy": ("prov:entity", "prov:wasGeneratedBy", "prov:activity"),
        "wasDerivedFrom": ("prov:generatedEntity", "prov:wasDerivedFrom", "prov:usedEntity"),
        "wasAssociatedWith": ("prov:activity", "prov:wasAssociatedWith", "prov:agent"),
    }
    for section, (left, predicate, right) in mapping.items():
        for _, targets in sorted(document[section].items()):
            lines.append(f"{targets[left]} {predicate} {targets[right]} .")
    result = "\n".join(lines) + "\n"
    _require(len(result.encode("utf-8")) <= MAX_BYTES, "ProvLimitExceeded")
    return result


def _interchange_document(document: Any) -> dict[str, Any]:
    """Normalize only the supported profile's standard literal equivalents."""
    _require(type(document) is dict and set(document) <= {"prefix", *SECTIONS} and "prefix" in document)
    prefixes = document["prefix"]
    _require(type(prefixes) is dict and {"cigar", "record"} <= set(prefixes) <= set(PREFIXES))
    _require(all(value == PREFIXES[key] for key, value in prefixes.items()))
    result: dict[str, Any] = {"prefix": dict(PREFIXES)}
    total = 0
    for section in SECTIONS:
        values = document.get(section, {})
        _require(type(values) is dict)
        total += len(values)
        _require(total <= MAX_RECORDS, "ProvLimitExceeded")
        result[section] = {}
        for identity, original in values.items():
            _require(type(original) is dict)
            attrs = dict(original)
            if section in RELATIONS:
                _require(
                    type(identity) is str
                    and len(identity) <= 130
                    and re.fullmatch(r"_:[A-Za-z][A-Za-z0-9_]{0,127}", identity) is not None
                )
                _require(set(attrs) == set(RELATIONS[section]))
                identity = "_:r_" + _digest([section, attrs])
                _require(identity not in result[section], "DuplicateProvRelation")
            else:
                _require(type(identity) is str and IDENTIFIER.fullmatch(identity) is not None)
                for key in ("cigar:startLine", "cigar:endLine"):
                    value = attrs.get(key)
                    if type(value) is dict:
                        _require(
                            set(value) == {"$", "type"}
                            and value["type"]
                            in ("xsd:int", "xsd:integer", "xsd:long", "xsd:positiveInteger", "xsd:nonNegativeInteger")
                        )
                        lexical = value["$"]
                        _require(
                            type(lexical) is str
                            and len(lexical) <= 33
                            and re.fullmatch(r"[+-]?[0-9]{1,32}", lexical) is not None
                        )
                        number = int(lexical)
                        _require(abs(number) <= MAX_SAFE_INTEGER)
                        if value["type"] == "xsd:int":
                            _require(-(2**31) <= number < 2**31)
                        if value["type"] == "xsd:positiveInteger":
                            _require(number > 0)
                        if value["type"] == "xsd:nonNegativeInteger":
                            _require(number >= 0)
                        attrs[key] = number
                value = attrs.get("cigar:lineageIncomplete")
                if type(value) is dict:
                    _require(set(value) == {"$", "type"} and value["type"] == "xsd:boolean")
                    _require(type(value["$"]) is str and value["$"] in ("true", "false", "1", "0"))
                    attrs["cigar:lineageIncomplete"] = value["$"] in ("true", "1")
                for key in ("cigar:observedAtTime", "cigar:validUntilTime"):
                    value = attrs.get(key)
                    if value is None:
                        continue
                    _require(type(value) is dict and set(value) == {"$", "type"} and value["type"] == "xsd:dateTime")
                    lexical = value["$"]
                    _require(type(lexical) is str and len(lexical) <= 40)
                    match = re.fullmatch(
                        r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})",
                        lexical,
                    )
                    if match is None:
                        raise ProvError("InvalidProvInput")
                    fraction = match[2] or ""
                    _require(not fraction[3:].strip("0"))
                    offset = match[3]
                    if offset != "Z":
                        _require(
                            int(offset[1:3]) <= 14
                            and int(offset[4:]) <= 59
                            and (int(offset[1:3]) != 14 or int(offset[4:]) == 0)
                        )
                    try:
                        date = datetime.fromisoformat(lexical).astimezone(UTC)
                        normalized = date.isoformat(timespec="milliseconds").replace("+00:00", "Z")
                    except ValueError, OverflowError:
                        raise ProvError("InvalidProvInput") from None
                    attrs[key] = {"$": normalized, "type": "xsd:dateTime"}
            result[section][identity] = attrs
    return result


def parse_interchange_json(payload: str | bytes, *, expected_domain: str) -> dict[str, Any]:
    """Untrusted semantic v1 import, not RDF import or authority admission.

    Named IDs are preserved; blank relation IDs are deterministically rebuilt.
    Missing empty sections and exact integer/boolean/time equivalents normalize.
    Unknown constructs and duplicate semantic relations are refused.
    """
    _require(type(payload) in (str, bytes))
    try:
        data = payload.encode("utf-8") if isinstance(payload, str) else payload
        _require(len(data) <= MAX_BYTES, "ProvLimitExceeded")

        def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, item in pairs:
                _require(key not in value)
                value[key] = item
            return value

        def nonfinite(_: str) -> None:
            raise ProvError("InvalidProvInput")

        document = _interchange_document(
            json.loads(data.decode("utf-8"), object_pairs_hook=members, parse_constant=nonfinite)
        )
        _validate(document, expected_domain)
        return document
    except (UnicodeError, TypeError, ValueError, OverflowError, RecursionError) as error:
        if type(error) is ProvError:
            raise
        raise ProvError("InvalidProvInput") from None
