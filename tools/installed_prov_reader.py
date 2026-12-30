"""SDK-free independent parser checks for the shared installed PROV corpus.

Optional test dependencies: the lockfile's prov and rdflib distributions. This
reader executes no CIGAR code and does not establish publisher authenticity.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
from typing import Any

MAX_BYTES = 16 * 1024 * 1024
CASES = {"context", "host_subset", "host_full"}
SECTIONS = ("entity", "activity", "agent")
RELATIONS = ("wasDerivedFrom", "used", "wasGeneratedBy", "wasAssociatedWith")


def require(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, "DuplicateKey")
        result[key] = value
    return result


def decode(payload: str | bytes) -> Any:
    return json.loads(payload, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NonfiniteValue")))


def read(path: Path) -> tuple[dict[str, Any], str]:
    require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), "NoncanonicalInput")
    with path.open("rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    require(len(data) <= MAX_BYTES, "InputLimitExceeded")
    value = decode(data)
    require(isinstance(value, dict) and set(value) == CASES, "InvalidMappingCorpus")
    for item in value.values():
        require(isinstance(item, dict) and set(item) == {"json", "turtle"} and
                all(isinstance(v, str) for v in item.values()), "InvalidSerialization")
    return value, hashlib.sha256(data).hexdigest()


def parse_case(item: dict[str, str]) -> dict[str, int]:
    # Imports are intentionally optional and explicit: no SDK imports, network
    # parser, XML input, plugin discovery or native process is used here.
    from prov.model import ProvDocument
    from rdflib import Graph, Namespace, URIRef

    document = decode(item["json"])
    parsed = ProvDocument.deserialize(content=item["json"], format="json")
    serialized = parsed.serialize(format="json")
    if not isinstance(serialized, str):
        raise ValueError("MissingParserSerialization")
    roundtrip = decode(serialized)
    for attrs in roundtrip.get("entity", {}).values():
        for key in ("cigar:startLine", "cigar:endLine"):
            if key in attrs:
                value = attrs[key]
                require(value["type"] == "xsd:int", "IntegerTypeChanged")
                attrs[key] = int(value["$"])
    for identity, attrs in roundtrip.get("activity", {}).items():
        for key in ("cigar:observedAtTime", "cigar:validUntilTime"):
            if key in attrs:
                original = document["activity"][identity][key]
                require(attrs[key]["type"] == original["type"] == "xsd:dateTime", "TimestampTypeChanged")
                require(datetime.fromisoformat(attrs[key]["$"]) == datetime.fromisoformat(original["$"]),
                        "TimestampChanged")
                attrs[key]["$"] = original["$"]
    for section in SECTIONS:
        require(roundtrip.get(section, {}) == document[section], "NamedRecordChanged")
    for section in RELATIONS:
        original_relations = sorted(json.dumps(v, sort_keys=True) for v in document[section].values())
        parsed_relations = sorted(json.dumps(v, sort_keys=True) for v in roundtrip.get(section, {}).values())
        require(parsed_relations == original_relations, "RelationChanged")
    rdf = Graph().parse(data=item["turtle"], format="turtle")
    prov = Namespace("http://www.w3.org/ns/prov#")

    def uri(identity: str) -> URIRef:
        require(identity.startswith("record:"), "UnexpectedRecordNamespace")
        return URIRef("urn:cigar:prov:v1:" + identity.removeprefix("record:"))

    for section in SECTIONS:
        for identity in document[section]:
            require((uri(identity), None, None) in rdf, "MissingRdfRecord")
    edges = {
        "wasDerivedFrom": ("prov:generatedEntity", prov.wasDerivedFrom, "prov:usedEntity"),
        "used": ("prov:activity", prov.used, "prov:entity"),
        "wasGeneratedBy": ("prov:entity", prov.wasGeneratedBy, "prov:activity"),
        "wasAssociatedWith": ("prov:activity", prov.wasAssociatedWith, "prov:agent"),
    }
    for section, (subject, predicate, target) in edges.items():
        for relation in document[section].values():
            require((uri(relation[subject]), predicate, uri(relation[target])) in rdf, "MissingRdfRelation")
    return {**{section: len(document[section]) for section in (*SECTIONS, *RELATIONS)}, "rdf_triples": len(rdf)}


def evaluate(actual: Path, expected: Path) -> dict[str, Any]:
    import importlib.metadata
    from rdflib import Graph
    from rdflib.compare import isomorphic

    corpus, actual_sha = read(actual)
    golden, expected_sha = read(expected)
    require(corpus == golden, "GoldenSerializationMismatch")
    versions = {name: importlib.metadata.version(name) for name in ("prov", "rdflib")}
    require(versions == {"prov": "3.2.2", "rdflib": "7.6.0"}, "UnexpectedParserVersion")
    cases = {}
    for name in sorted(CASES):
        cases[name] = parse_case(corpus[name])
        # Full RDF comparison covers all attributes and literal values in
        # addition to the explicit named-record and unqualified edge checks.
        actual_rdf = Graph().parse(data=corpus[name]["turtle"], format="turtle")
        expected_rdf = Graph().parse(data=golden[name]["turtle"], format="turtle")
        require(isomorphic(actual_rdf, expected_rdf), "RdfGraphChanged")
    require(read(actual)[1] == actual_sha and read(expected)[1] == expected_sha, "InputDrift")
    return {"schema": "cigar.installed-prov-reader.v1", "passed": True, "actual_sha256": actual_sha,
            "expected_sha256": expected_sha, "parser_versions": versions, "cases": cases,
            "input_stable": True, "release_qualified": False, "publisher_authenticated": False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actual", type=Path, required=True)
    parser.add_argument("--expected", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.actual, args.expected), sort_keys=True))


if __name__ == "__main__":
    main()
