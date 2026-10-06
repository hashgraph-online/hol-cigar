"""Prospectively bound analysis rules; file integrity is not publisher/host trust."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, cast

from durable_acceptance import binding, canonical, decode, strict_binding, strict_record, write
from durable_acceptance_fixture import encoded
from durable_update_evidence import validate_plan, schedule, first_variant

EXECUTION_SCHEMA = "cigar.acceptance-execution-registration.v3"
MAX_RULES = 512 * 1024

PROFILE = "checkpoint-maintenance-resume.v2"
RULES = {
    "schema": "cigar.acceptance-analysis-rules.v1",
    "profile": PROFILE,
    "warmups": 2,
    "measured_updates_per_phase": 12,
    "minimum_overlapping_reads_per_phase": 32,
    "cohorts_per_cell": 8,
    "ack_statistic": "within-process median, paired-process median ratios",
    "blob_statistic": "within-process arithmetic mean of all 36 measured writes",
    "read_statistic": "registered quantile .99 of successful overlapping compile calls",
    "reader_identity": "public reader index 0..3, exactly one per measured update; historical unindexed reads unsupported",
    "nonoverlap_policy": "retained supplemental, never erase failed started reads",
    "bootstrap": "seeded 10000 draws of whole paired process cohorts",
    "benefit_cells": "small-source/5000,10000",
    "ack_ratio_maximum": .5,
    "blob_ratio_maximum": .2,
    "read_restore_ratio_maximum": 1.2,
    "interval_policy": "descriptive; intervals are not gate substitutes",
    "maintenance": "checkpoint close/load/reopen/Resume; compaction unsupported",
}
RULES_SHA256 = hashlib.sha256(encoded(RULES)).hexdigest()



def rule_body(prepared_binding: dict[str, Any], prepared: dict[str, Any], sources: list[dict[str, Any]]) -> dict[str, Any]:
    if hashlib.sha256(encoded(RULES)).hexdigest() != RULES_SHA256:
        raise ValueError("AnalysisRuleConstantDrift")
    strict_binding(prepared_binding)
    plan = validate_plan(prepared["reducer_plan"])
    if plan["purpose"] != "acceptance" or plan["cohorts"] != 8:
        raise ValueError("ProspectiveAcceptancePlanRequired")
    if encoded([plan["warmup_updates"], plan["updates_per_phase"], plan["min_reads_per_phase"]]) != encoded([2, 12, 32]):
        raise ValueError("ProspectiveSamplingPlanMismatch")
    cases = prepared["cases"]
    if type(cases) is not list or len(cases) != 256:
        raise ValueError("ProspectiveCompleteMatrixRequired")
    admitted: list[dict[str, Any]] = []
    for position, cell in enumerate(schedule(plan)):
        count, runtime, workload, cohort = cell
        first = first_variant(plan, cell)
        for variant in (first, "candidate" if first == "reference" else "reference"):
            item = cases[len(admitted)]
            strict_record(item, {"name", "pair_position", "variant", "config"}, "ClosedProspectiveCaseRequired")
            strict_binding(item["config"])
            expected = {"name": f"{position:03d}-{count}-{runtime}-{workload}-{cohort}-{variant}", "pair_position": position, "variant": variant, "config": item["config"]}
            if encoded(item) != encoded(expected):
                raise ValueError("ProspectiveSeededOrderMismatch")
            admitted.append(expected)
    if type(sources) is not list or not 1 <= len(sources) <= 128:
        raise ValueError("ProspectiveSourceClosureRequired")
    names = set()
    for item in sources:
        strict_binding(item)
        if item["path"] in names:
            raise ValueError("ProspectiveDuplicateSource")
        names.add(item["path"])
    body = {"schema": "cigar.prospective-analysis-registration.v1", "execution_schema": EXECUTION_SCHEMA,
            "schedule_profile": PROFILE, "rules": RULES, "rules_sha256": RULES_SHA256,
            "prepared_registration": prepared_binding, "original_reducer_plan": plan,
            "ordered_cases": admitted, "source_closure": sources,
            "authentication": "external original-run review required, never a hash verdict"}
    return cast(dict[str, Any], decode(encoded(body), maximum=MAX_RULES))


def rule_identity(path: Path) -> dict[str, Any]:
    path = canonical(path)
    before = path.stat()
    if before.st_size > MAX_RULES:
        raise ValueError("ProspectiveRulesBound")
    body = path.read_bytes()
    after = path.stat()
    keys = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if any(getattr(before, key) != getattr(after, key) for key in keys) or len(body) != before.st_size:
        raise ValueError("ProspectiveRulesIdentityDrift")
    return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
            "device": str(before.st_dev), "inode": str(before.st_ino), "mtime_ns": str(before.st_mtime_ns), "ctime_ns": str(before.st_ctime_ns)}


def emit_rules(path: Path, prepared_binding: dict[str, Any], prepared: dict[str, Any], sources: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    body = rule_body(prepared_binding, prepared, sources)
    record = write(path, body, maximum=MAX_RULES)
    return record, rule_identity(path)


def validate_rules(manifest: dict[str, Any], prepared: dict[str, Any]) -> dict[str, Any]:
    if manifest.get("schema") != EXECUTION_SCHEMA:
        raise ValueError("ProspectiveRulesProfileRequired")
    prepared_record = strict_binding(manifest["prepared"])
    prepared_path = Path(prepared_record["path"])
    if prepared_record["bytes"] > 4 * 1024 * 1024 or binding(prepared_path) != prepared_record:
        raise ValueError("ProspectivePreparedBindingChanged")
    actual_prepared = decode(prepared_path.read_bytes(), maximum=4 * 1024 * 1024)
    if encoded(actual_prepared) != encoded(prepared):
        raise ValueError("ProspectivePreparedContentMismatch")
    if type(manifest["sources"]) is not list or not 1 <= len(manifest["sources"]) <= 128:
        raise ValueError("ProspectiveSourceClosureRequired")
    for source in manifest["sources"]:
        strict_binding(source)
        if binding(Path(source["path"])) != source:
            raise ValueError("ProspectiveSourceBindingChanged")
    record = strict_binding(manifest["analysis_rules"])
    identity = strict_record(manifest["analysis_rules_identity"], {"path", "bytes", "sha256", "device", "inode", "mtime_ns", "ctime_ns"}, "ClosedProspectiveRuleIdentityRequired")
    for key in ("device", "inode", "mtime_ns", "ctime_ns"):
        value = identity[key]
        if type(value) is not str or not 1 <= len(value) <= 20 or not value.isascii() or not value.isdecimal() or str(int(value)) != value or int(value) >= 2**64:
            raise ValueError("CanonicalProspectiveRuleIdentityRequired")
    if encoded({key: identity[key] for key in ("path", "bytes", "sha256")}) != encoded(record) or type(identity["bytes"]) is not int:
        raise ValueError("ProspectiveRuleIdentityBindingMismatch")
    path = Path(record["path"])
    if record["bytes"] > MAX_RULES or binding(path) != record or encoded(rule_identity(path)) != encoded(identity):
        raise ValueError("ProspectiveRulesBindingChanged")
    raw = path.read_bytes()
    body = cast(dict[str, Any], decode(raw, maximum=MAX_RULES))
    expected = rule_body(manifest["prepared"], prepared, manifest["sources"])
    if raw != encoded(body) or encoded(body) != encoded(expected):
        raise ValueError("ProspectiveRulesContentMismatch")
    if encoded(rule_identity(path)) != encoded(identity):
        raise ValueError("ProspectiveRulesIdentityDrift")
    return body


def validate_execution_rules(registration: dict[str, Any]) -> dict[str, Any]:
    record = strict_binding(registration)
    path = Path(record["path"])
    if record["bytes"] > 4 * 1024 * 1024 or binding(path) != record:
        raise ValueError("ProspectiveExecutionBindingChanged")
    manifest = cast(dict[str, Any], decode(path.read_bytes(), maximum=4 * 1024 * 1024))
    prepared_record = strict_binding(manifest["prepared"])
    prepared_path = Path(prepared_record["path"])
    if prepared_record["bytes"] > 4 * 1024 * 1024 or binding(prepared_path) != prepared_record:
        raise ValueError("ProspectivePreparedBindingChanged")
    prepared = cast(dict[str, Any], decode(prepared_path.read_bytes(), maximum=4 * 1024 * 1024))
    body = validate_rules(manifest, prepared)
    from durable_acceptance_controller import runtime_sources
    if [item["path"] for item in manifest["sources"]] != [str(path) for path in runtime_sources()]:
        raise ValueError("ProspectiveExecutingSourceClosureMissing")
    return body
