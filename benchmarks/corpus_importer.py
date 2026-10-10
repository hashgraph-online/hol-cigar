"""Offline source-preserving adapters; no SDK, ranking, model, or network calls.

Compiled corpora are not release evidence. Runtime inputs never contain answer,
program, gold-index, or annotation fields. All source facts use one public
rendering irrespective of annotations; especially FinQA table rows.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import hashlib
import json
from typing import Any, cast

MAX_DOCUMENTS = 8192
MAX_TASKS = 4096
MAX_BYTES = 64 * 1024**2
MAX_DOCUMENT_BYTES = 1024**2
DOMAINS = ("scientific", "code", "business")
# Rust char::is_whitespace (Unicode White_Space), used by Document validation.
# Python str.strip also removes U+001C..U+001F, which Rust accepts as text.
NATIVE_WHITESPACE = frozenset("\u0009\u000a\u000b\u000c\u000d\u0020\u0085\u00a0\u1680"
                              "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
                              "\u2028\u2029\u202f\u205f\u3000")


def native_document_text(body: str) -> bool:
    """Classify original bytes without trimming, normalization or label access."""
    return any(character not in NATIVE_WHITESPACE for character in body)


def require(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def encoded(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()


def identity(kind: str, *values: Any) -> str:
    return kind + "-" + hashlib.sha256(encoded(values)).hexdigest()[:32]


def text(value: Any) -> str:
    require(type(value) is str and 0 < len(value.encode()) <= MAX_DOCUMENT_BYTES,
            "OriginalBoundedTextRequired")
    return cast(str, value)


@dataclass(frozen=True)
class Unit:
    dataset: str
    domain: str
    key: str
    facts: dict[str, str]
    queries: dict[str, str]
    # Scorer-only metadata, separate from all facts/query construction.
    labels: dict[str, tuple[str, ...]]
    uncertain_queries: tuple[str, ...] = ()


def qasper(data: Any) -> list[Unit]:
    """Original Ai2 JSON paper dictionary, not a Hugging Face projection."""
    require(type(data) is dict, "QasperPaperDictionaryRequired")
    units = []
    for paper_id, paper in sorted(data.items()):
        require(type(paper_id) is str and type(paper) is dict, "QasperPaperRequired")
        facts: dict[str, str] = {}
        for name in ("title", "abstract"):
            if paper.get(name):
                facts[name] = text(paper[name])
        for section_index, section in enumerate(paper["full_text"]):
            if section["section_name"]:
                facts[f"heading-{section_index}"] = text(section["section_name"])
            for paragraph_index, paragraph in enumerate(section["paragraphs"]):
                if paragraph != "":
                    facts[f"paragraph-{section_index}-{paragraph_index}"] = text(paragraph)
        for figure_index, figure in enumerate(paper["figures_and_tables"]):
            if figure["caption"] != "":
                facts[f"figure-{figure_index}"] = text(figure["caption"])
        reverse: dict[str, list[str]] = defaultdict(list)
        for locator, body in facts.items():
            reverse[body.replace("\n", " ").strip()].append(locator)
        queries, labels, uncertain = {}, {}, []
        for qa in paper["qas"]:
            key = text(qa["question_id"])
            require(key not in queries, "DuplicateQasperQuestion")
            queries[key] = text(qa["question"])
            support: set[str] = set()
            incomplete = not bool(qa["answers"])
            for annotation in qa["answers"]:
                answer = annotation["answer"]
                require(type(answer["unanswerable"]) is bool, "QasperAnswerabilityRequired")
                evidence = answer["evidence"]
                require(type(evidence) is list, "QasperEvidenceRequired")
                if (answer["unanswerable"] and evidence) or (not answer["unanswerable"] and not evidence):
                    incomplete = True
                for item in evidence:
                    original = text(item).replace("\n", " ").strip()
                    # Explicit adapter convention; unmatched figures fail.
                    if original.startswith("FLOAT SELECTED: "):
                        original = original[len("FLOAT SELECTED: "):]
                    # Match the official reader's normalized containment rule;
                    # retain the entire original fact as the citation unit.
                    matches = reverse.get(original, []) or [locator for body, locators in reverse.items()
                                                            if original and original in body for locator in locators]
                    if not matches:
                        incomplete = True
                    support.update(matches)
            labels[key] = tuple(sorted(support))
            if incomplete:
                uncertain.append(key)
        units.append(Unit("qasper", "scientific", paper_id, facts, queries, labels, tuple(sorted(uncertain))))
    return units


def finqa(data: Any) -> list[Unit]:
    """Original financial pages; independent report/year clustering.

    Public table rendering preserves cells and includes the same header on every
    row. Gold values are never used as document text or rendering templates.
    """
    require(type(data) is list, "FinqaEntryListRequired")
    groups: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for entry in data:
        page_id = text(entry["id"])
        require(page_id not in seen, "DuplicateFinqaExample")
        seen.add(page_id)
        path = page_id.rsplit("-", 1)[0]
        segments = path.split("/")
        require(len(segments) >= 3 and len(segments[1]) == 4
                and segments[1].isdigit(), "FinqaReportIdentityRequired")
        report = "/".join(segments[:2])
        group = groups.setdefault(report, {"facts": {}, "queries": {}, "labels": {}})
        local: dict[str, str] = {}
        public_text = entry["pre_text"] + entry["post_text"]
        for index, body in enumerate(public_text):
            if body != "":
                local[f"text_{index}"] = text(body)
        table = entry["table"]
        require(type(table) is list and len(table) > 0
                and all(type(row) is list and len(row) == len(table[0])
                        and all(type(cell) is str for cell in row) for row in table),
                "RectangularFinqaTableRequired")
        for index, row in enumerate(table):
            local[f"table_{index}"] = text(encoded({"columns": table[0], "row": row}).decode().rstrip("\n"))
        locations = {}
        for locator, body in local.items():
            location = path + ":" + locator
            if location in group["facts"]:
                require(group["facts"][location] == body, "FinqaPageContentDrift")
            group["facts"][location] = body
            locations[locator] = location
        qa = entry["qa"]
        group["queries"][page_id] = text(qa["question"])
        require(type(qa["gold_inds"]) is dict, "FinqaGoldIndexDictionaryRequired")
        require(bool(qa["gold_inds"]), "FinqaAnswerableMissingEvidence")
        require(set(qa["gold_inds"]) <= set(locations), "UnmappedFinqaEvidence")
        group["labels"][page_id] = tuple(sorted(locations[key] for key in qa["gold_inds"]))
    return [Unit("finqa", "business", key, value["facts"], value["queries"], value["labels"])
            for key, value in sorted(groups.items())]


def conala(data: Any) -> list[Unit]:
    """Curated pairs only, grouped by original Stack Overflow question.

    Intent is the query. Only original code is a fact; query text is never
    copied into document text. All matching curated alternatives are annotated.
    """
    require(type(data) is list, "ConalaCuratedListRequired")
    groups: dict[str, dict[str, Any]] = {}
    for row in data:
        require(type(row["question_id"]) is int and row["question_id"] > 0,
                "ConalaQuestionIdentityRequired")
        key = str(row["question_id"])
        body = text(row["snippet"])
        query = row["rewritten_intent"] if row["rewritten_intent"] is not None else row["intent"]
        query = text(query)
        group = groups.setdefault(key, {"facts": {}, "queries": {}, "labels": defaultdict(set)})
        locator = identity("snippet", body)
        query_key = identity("query", query)
        group["facts"][locator] = body
        group["queries"][query_key] = query
        group["labels"][query_key].add(locator)
    return [Unit("conala", "code", key, value["facts"], value["queries"],
                 {question: tuple(sorted(locations)) for question, locations in value["labels"].items()})
            for key, value in sorted(groups.items())]


def public_unit(unit: Unit) -> dict[str, Any]:
    """No label field is read here, including during IDs/order construction."""
    source = identity("source", unit.dataset, unit.key)
    documents: list[dict[str, Any]] = [{"id": identity("doc", unit.dataset, unit.key, locator),
                  "source": source, "text": body, "start_line": 1}
                 for locator, body in sorted(unit.facts.items()) if native_document_text(body)]
    fragments = [{"dataset": unit.dataset, "source_unit": unit.key, "locator": locator,
                  "id": identity("doc", unit.dataset, unit.key, locator), "source": source,
                  "text": body, "start_line": 1, "reason": "native-whitespace-only"}
                 for locator, body in sorted(unit.facts.items()) if not native_document_text(body)]
    authorized = sorted(document["id"] for document in documents)
    tasks = [{"id": identity("task", unit.dataset, unit.key, key), "domain": unit.domain,
              "query": query, "authorized_ids": authorized, "required_ids": []}
             for key, query in sorted(unit.queries.items())]
    return {"documents": documents, "tasks": tasks, "non_document_fragments": fragments}


def assemble(held_out: list[Unit], tuning: list[Unit], *, seed: int = 1504,
             units_per_domain: int = 64) -> dict[str, Any]:
    """Select whole units using public identities; no gold-based attrition.

    Exact content overlap with any tuning unit is an explicit failure. Never
    rename duplicate text to make a held-out split appear independent.
    """
    require(type(seed) is int and 0 <= seed < 2**32 and type(units_per_domain) is int
            and 8 <= units_per_domain <= 512, "RegisteredSelectionRequired")
    require(len({(unit.dataset, unit.key) for unit in held_out}) == len(held_out),
            "DuplicateSourceUnit")
    tuning_units = {(unit.dataset, unit.key) for unit in tuning}
    tuning_text = {hashlib.sha256(body.encode()).hexdigest()
                   for unit in tuning for body in unit.facts.values()}
    selected: list[Unit] = []
    for domain in DOMAINS:
        candidates = [unit for unit in held_out if unit.domain == domain]
        require(len(candidates) >= 8, "InsufficientIndependentSourceUnits")
        candidates.sort(key=lambda unit: (hashlib.sha256(encoded([seed, unit.dataset, unit.key])).hexdigest(),
                                          unit.dataset, unit.key))
        selected.extend(candidates[:units_per_domain])
    require(not any((unit.dataset, unit.key) in tuning_units for unit in selected),
            "TuningSourceUnitOverlap")
    require(not any(hashlib.sha256(body.encode()).hexdigest() in tuning_text
                    for unit in selected for body in unit.facts.values()), "TuningTextOverlap")
    documents, tasks, scoring, mappings, annotation_review, fragments = [], [], [], [], [], []
    # Equal code snippets or query text are one dependency component for
    # inference, even though source-specific citation IDs remain distinct.
    parents = {identity("cluster", unit.dataset, unit.key): identity("cluster", unit.dataset, unit.key)
               for unit in selected}

    def root(key: str) -> str:
        while parents[key] != key:
            key = parents[key]
        return key

    content_owners: dict[tuple[str, str], str] = {}
    for unit in selected:
        cluster = identity("cluster", unit.dataset, unit.key)
        dependencies = ([("fact", body) for body in unit.facts.values()]
                        + [("query", query) for query in unit.queries.values()]) if unit.domain == "code" else []
        for kind, body in dependencies:
            dependency_key = (kind, hashlib.sha256(body.encode()).hexdigest())
            if dependency_key in content_owners:
                a, b = sorted((root(cluster), root(content_owners[dependency_key])))
                parents[b] = a
            content_owners[dependency_key] = cluster
    for unit in selected:
        public = public_unit(unit)
        documents.extend(public["documents"])
        tasks.extend(public["tasks"])
        fragments.extend(public["non_document_fragments"])
        cluster = root(identity("cluster", unit.dataset, unit.key))
        for key in sorted(unit.queries):
            require(key in unit.labels and set(unit.labels[key]) <= set(unit.facts),
                    "UnmappedAnnotation")
            available = {doc["id"] for doc in public["documents"]}
            original_support = {identity("doc", unit.dataset, unit.key, locator)
                                for locator in unit.labels[key]}
            support = sorted(original_support & available)
            unavailable = sorted(original_support - available)
            task_id = identity("task", unit.dataset, unit.key, key)
            uncertain = key in unit.uncertain_queries or bool(unavailable)
            if uncertain:
                annotation_review.append({"task": task_id, "dataset": unit.dataset, "source_unit": unit.key,
                                          "source_question": key, "mapped_partial_support_ids": support,
                                          "reason": "missing-or-unmapped-original-annotation"})
                if unavailable:
                    annotation_review[-1]["unavailable_support_ids"] = unavailable
                    annotation_review[-1]["reason"] = "native-unavailable-original-annotation"
            scoring.append({"id": task_id, "domain": unit.domain, "cluster": cluster,
                            "expectation": "unannotated" if uncertain else ("answerable" if support else "unanswerable"),
                            "authorized_ids": sorted(doc["id"] for doc in public["documents"]),
                            "support_ids": [] if uncertain else support, "contradiction_ids": [], "mandatory_ids": []})
        mappings.append({"dataset": unit.dataset, "unit": unit.key, "cluster": cluster,
                         "document_ids": sorted(doc["id"] for doc in public["documents"])})
    # Code search uses all selected code facts as the shared authorized corpus,
    # independently of each curated pair's gold snippet.
    code_ids = sorted(doc["id"] for doc in documents
                      if any(doc["source"] == identity("source", unit.dataset, unit.key)
                             for unit in selected if unit.domain == "code"))
    for rows in (tasks, scoring):
        for task in rows:
            if task["domain"] == "code":
                task["authorized_ids"] = code_ids
    workload = {"schema": "cigar.retrieval-workload.v1", "documents": documents,
                "edges": [], "tasks": tasks}
    inventory = {"schema": "cigar.retrieval-tasks.v2", "tuning_document_ids": [], "tasks": scoring}
    require(len(documents) <= MAX_DOCUMENTS and 0 < len(tasks) <= MAX_TASKS
            and len(encoded(workload)) <= MAX_BYTES
            and all(len(task["authorized_ids"]) <= 4096 for task in tasks), "WorkloadBound")
    return {"workload": workload, "scorer_inventory": inventory,
            "source_mapping": mappings, "annotation_review": annotation_review, "counts": {
                domain: {"units": sum(unit.domain == domain for unit in selected),
                         "independent_clusters": len({row["cluster"] for row in scoring if row["domain"] == domain}),
                         "tasks": sum(row["domain"] == domain for row in tasks),
                         "unannotated_tasks": sum(row["domain"] == domain and row["expectation"] == "unannotated"
                                                  for row in scoring)} for domain in DOMAINS},
            "tuning_disjoint_by_source_and_exact_content": True,
            "inference_clustering_version": "code-exact-snippet-or-query.v2",
            "document_input_profile": "native-nonwhitespace.v1",
            "non_document_fragments": fragments,
            "counterevidence_annotations_present": False, "release_qualified": False}


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, "DuplicateJSONKey")
        result[key] = value
    return result


def reject_constant(value: str) -> Any:
    raise ValueError("NonFiniteJSONConstant")


def read_source(path: str, format_name: str) -> tuple[Any, dict[str, Any]]:
    """Read a bounded, canonical regular file through one guarded descriptor."""
    import os
    from pathlib import Path
    import stat

    source = Path(path)
    require(source.is_absolute() and source.resolve(strict=True) == source
            and not source.is_symlink(), "CanonicalSourceRequired")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_BYTES,
                "BoundedRegularSourceRequired")
        chunks, count = [], 0
        while chunk := os.read(fd, 64 * 1024):
            count += len(chunk)
            require(count <= MAX_BYTES, "SourceByteBound")
            chunks.append(chunk)
        body = b"".join(chunks)
        def stable(value: os.stat_result) -> tuple[int, ...]:
            return (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                    value.st_gid, value.st_nlink, value.st_size,
                    value.st_mtime_ns, value.st_ctime_ns)
        require(count == before.st_size and stable(before) == stable(os.fstat(fd))
                == stable(source.stat()) and source.resolve(strict=True) == source
                and not source.is_symlink(), "SourceFDPathDrift")
    finally:
        os.close(fd)
    decoded = body.decode("utf-8")
    def load(value: str) -> Any:
        return json.loads(value, object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    require(format_name in ("json", "jsonl"), "ExplicitSourceFormatRequired")
    data = load(decoded) if format_name == "json" else [load(line) for line in decoded.splitlines() if line.strip()]
    return data, {"path": str(source), "bytes": count,
                  "sha256": hashlib.sha256(body).hexdigest(), "format": format_name}


def compile_sources(sources: list[tuple[str, str, str, str]], output: str,
                    *, seed: int = 1504, units_per_domain: int = 64) -> dict[str, Any]:
    """Compile local original schemas, retaining label-free tuning exclusions."""
    import os
    from pathlib import Path

    destination = Path(output)
    require(destination.is_absolute() and destination.parent.resolve(strict=True)
            == destination.parent and not destination.parent.is_symlink()
            and not destination.exists() and not destination.is_symlink(),
            "ExclusiveCanonicalOutputRequired")
    adapters = {"qasper": qasper, "finqa": finqa, "conala": conala}
    held_out: list[Unit] = []
    tuning: list[Unit] = []
    pins: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    total = 0
    for role, dataset, format_name, path in sources:
        require(role in ("held-out", "tuning") and dataset in adapters
                and (role, dataset) not in seen, "UniqueExplicitSourceRequired")
        require(dataset == "conala" or format_name == "json", "OriginalDatasetSchemaRequired")
        seen.add((role, dataset))
        data, descriptor = read_source(path, format_name)
        total += descriptor["bytes"]
        require(total <= MAX_BYTES, "AggregateSourceByteBound")
        descriptor.update(role=role, dataset=dataset)
        pins.append(descriptor)
        (held_out if role == "held-out" else tuning).extend(adapters[dataset](data))
    require({dataset for role, dataset in seen if role == "held-out"}
            == set(adapters), "AllThreeHeldOutSchemasRequired")
    result = assemble(held_out, tuning, seed=seed, units_per_domain=units_per_domain)
    exclusions = {"schema": "cigar.retrieval-tuning-exclusions.v1", "source_pins": pins,
                  "seed": seed, "units_per_domain": units_per_domain,
                  "tuning_units": [{"dataset": unit.dataset, "key": unit.key,
                                    "source": identity("source", unit.dataset, unit.key),
                                    "fact_sha256": sorted(hashlib.sha256(body.encode()).hexdigest()
                                                          for body in unit.facts.values())}
                                   for unit in sorted(tuning, key=lambda unit: (unit.dataset, unit.key))],
                  "source_and_exact_content_overlap_refused": True,
                  "release_qualified": False}
    outputs = {"label-blind-workload.json": result["workload"],
               "scorer-only-inventory.json": result["scorer_inventory"],
               "source-mapping.json": result["source_mapping"],
               "scorer-only-annotation-review.json": result["annotation_review"],
               "non-document-fragments.json": {"schema": "cigar.corpus-non-document-fragments.v1",
                                               "fragments": result["non_document_fragments"]},
               "tuning-exclusions.json": exclusions,
               "import-result.json": {key: value for key, value in result.items()
                                      if key not in ("workload", "scorer_inventory", "source_mapping", "annotation_review", "non_document_fragments")}}
    bodies = {name: encoded(value) for name, value in outputs.items()}
    require(sum(len(body) for body in bodies.values()) <= MAX_BYTES, "AggregateOutputByteBound")
    for descriptor in pins:
        _, current = read_source(descriptor["path"], descriptor["format"])
        require(all(current[key] == descriptor[key] for key in current), "InputChangedBeforePublication")
    destination.mkdir(mode=0o700)
    for name, body in bodies.items():
        fd = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(body)
        except BaseException:
            # Preserve any partial output; never retry or erase a failed run.
            raise
    return {"output": str(destination), "counts": result["counts"],
            "release_qualified": False}


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Offline original QASPER/FinQA/CoNaLa corpus compiler; no network or scoring")
    for dataset in ("qasper", "finqa", "conala"):
        parser.add_argument("--" + dataset, required=True)
        parser.add_argument("--tuning-" + dataset)
    parser.add_argument("--conala-format", choices=("json", "jsonl"), default="json")
    parser.add_argument("--tuning-conala-format", choices=("json", "jsonl"), default="json")
    parser.add_argument("--seed", type=int, default=1504)
    parser.add_argument("--units-per-domain", type=int, default=64)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    sources = []
    for role, prefix in (("held-out", ""), ("tuning", "tuning_")):
        for dataset in ("qasper", "finqa", "conala"):
            path = getattr(args, prefix + dataset)
            if path:
                format_name = getattr(args, prefix + "conala_format") if dataset == "conala" else "json"
                sources.append((role, dataset, format_name, path))
    print(json.dumps(compile_sources(sources, args.output, seed=args.seed,
                                    units_per_domain=args.units_per_domain), sort_keys=True))


if __name__ == "__main__":
    main()
