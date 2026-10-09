"""Prospectively bound analysis rules; file integrity is not publisher/host trust."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from durable_acceptance import binding, canonical, decode, strict_binding, strict_record, write
from durable_acceptance_fixture import encoded
from durable_update_evidence import validate_plan, schedule, first_variant

from durable_acceptance_checkpoint_contract import CHECKPOINT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA, manifest_storage_contract, storage_contract, require_compactor_storage_contract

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
COMPACT_PROFILE = "compact-copy-maintenance-resume.v3"
COMPACT_EXECUTION_SCHEMA = "cigar.acceptance-execution-registration.v4"
COMPACT_RULES = {**RULES, "schema": "cigar.acceptance-analysis-rules.v2", "profile": COMPACT_PROFILE,
                 "maintenance": "closed source20 / actual compact-copy / independently verified closed output20 / explicit reopen Resume21",
                 "maintenance_cost": "close + gated preflight + actual copy + retained hashes + independent verification + reopen + authority",
                 "compact_bridge": "same-sequence full unnormalized cell/receipt comparison; never a primary ledger entry"}
COMPACT_RULES_SHA256 = hashlib.sha256(encoded(COMPACT_RULES)).hexdigest()

STDIO_COMPACT_PROFILE = "compact-copy-maintenance-resume.v4"
STDIO_COMPACT_EXECUTION_SCHEMA = "cigar.acceptance-execution-registration.v5"
STDIO_COMPACT_RULES = {**COMPACT_RULES, "schema": "cigar.acceptance-analysis-rules.v3",
                       "profile": STDIO_COMPACT_PROFILE,
                       "completion_protocol": "owned-stdio-release-byte.v2"}
STDIO_COMPACT_RULES_SHA256 = hashlib.sha256(encoded(STDIO_COMPACT_RULES)).hexdigest()


def analysis_policy(profile: str) -> tuple[dict[str, Any], str]:
    if profile == PROFILE:
        policy, digest = RULES, RULES_SHA256
    elif profile == COMPACT_PROFILE:
        policy, digest = COMPACT_RULES, COMPACT_RULES_SHA256
    elif profile == STDIO_COMPACT_PROFILE:
        policy, digest = STDIO_COMPACT_RULES, STDIO_COMPACT_RULES_SHA256
    else:
        raise ValueError("ClosedAnalysisScheduleProfileRequired")
    if hashlib.sha256(encoded(policy)).hexdigest() != digest:
        raise ValueError("AnalysisRuleConstantDrift")
    return decode(encoded(policy)), digest



def rule_body(prepared_binding: dict[str, Any], prepared: dict[str, Any], sources: list[dict[str, Any]], *, profile: str = PROFILE,
              compactor: dict[str, Any] | None = None, historical: bool = False, registered_storage: dict[str, Any] | None = None) -> dict[str, Any]:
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
    policy, policy_hash = analysis_policy(profile)
    compact = profile in (COMPACT_PROFILE, STDIO_COMPACT_PROFILE)
    if compact:
        from durable_acceptance_compaction import admit_compactor
        if compactor is None:
            raise ValueError("ProspectiveMatchedCompactorRequired")
        admit_compactor(compactor, 1024**3, historical=historical or profile == COMPACT_PROFILE)
        expected_protocol = "owned-fd-release-byte.v1" if profile == COMPACT_PROFILE else "owned-stdio-release-byte.v2"
        if compactor["completion_protocol"] != expected_protocol:
            raise ValueError("ProspectiveCompactorProtocolMismatch")
        if encoded(compactor["worker"]) != encoded(prepared["sdk_runtime_inventory"]["variants"]["candidate"]["worker"]):
            raise ValueError("MatchedCandidateCompactorRequired")
    elif compactor is not None:
        raise ValueError("LegacyRulesCannotDeclareCompactor")
    body: dict[str, Any] = {"schema": "cigar.prospective-analysis-registration.v3" if profile == STDIO_COMPACT_PROFILE else "cigar.prospective-analysis-registration.v2" if compact else "cigar.prospective-analysis-registration.v1", "execution_schema": STDIO_COMPACT_EXECUTION_SCHEMA if profile == STDIO_COMPACT_PROFILE else COMPACT_EXECUTION_SCHEMA if compact else EXECUTION_SCHEMA,
            "schedule_profile": profile, "rules": policy, "rules_sha256": policy_hash,
            "prepared_registration": prepared_binding, "original_reducer_plan": plan,
            "ordered_cases": admitted, "source_closure": sources,
            "authentication": "external original-run review required, never a hash verdict"}
    if compact:
        if compactor is None:
            raise ValueError("ProspectiveMatchedCompactorRequired")
        body["matched_compactor"] = compactor
    if registered_storage is not None:
        if (compact and profile != STDIO_COMPACT_PROFILE) or set(registered_storage) != {"schema", "max_database_bytes", "max_checkpoint_bytes"} or registered_storage != storage_contract(registered_storage.get("max_database_bytes"), registered_storage.get("max_checkpoint_bytes")):
            raise ValueError("ClosedRegisteredStorageContractRequired")
        if compact:
            require_compactor_storage_contract(compactor, registered_storage)
        body.update(schema="cigar.prospective-analysis-registration.v5" if compact else "cigar.prospective-analysis-registration.v4", execution_schema=COMBINED_EXECUTION_SCHEMA if compact else CHECKPOINT_EXECUTION_SCHEMA, storage_contract=registered_storage)
    return decode(encoded(body), maximum=MAX_RULES)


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


def emit_rules(path: Path, prepared_binding: dict[str, Any], prepared: dict[str, Any], sources: list[dict[str, Any]], *, profile: str = PROFILE,
               compactor: dict[str, Any] | None = None, registered_storage: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    body = rule_body(prepared_binding, prepared, sources, profile=profile, compactor=compactor, registered_storage=registered_storage)
    record = write(path, body, maximum=MAX_RULES)
    return record, rule_identity(path)


def validate_rules(manifest: dict[str, Any], prepared: dict[str, Any]) -> dict[str, Any]:
    compact = manifest.get("schema") in (COMPACT_EXECUTION_SCHEMA, STDIO_COMPACT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA)
    profile = manifest.get("schedule_profile") if compact else manifest.get("schedule_profile", PROFILE)
    if manifest.get("schema") not in (EXECUTION_SCHEMA, COMPACT_EXECUTION_SCHEMA, STDIO_COMPACT_EXECUTION_SCHEMA, CHECKPOINT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA) or profile != (STDIO_COMPACT_PROFILE if manifest.get("schema") in (STDIO_COMPACT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA) else COMPACT_PROFILE if compact else PROFILE):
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
    body = decode(raw, maximum=MAX_RULES)
    expected = rule_body(manifest["prepared"], prepared, manifest["sources"], profile=profile, compactor=manifest.get("compactor") if compact else None, historical=True, registered_storage=manifest_storage_contract(manifest))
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
    manifest = decode(path.read_bytes(), maximum=4 * 1024 * 1024)
    prepared_record = strict_binding(manifest["prepared"])
    prepared_path = Path(prepared_record["path"])
    if prepared_record["bytes"] > 4 * 1024 * 1024 or binding(prepared_path) != prepared_record:
        raise ValueError("ProspectivePreparedBindingChanged")
    prepared = decode(prepared_path.read_bytes(), maximum=4 * 1024 * 1024)
    body = validate_rules(manifest, prepared)
    from durable_acceptance_controller import runtime_sources
    if [item["path"] for item in manifest["sources"]] != [str(path) for path in runtime_sources()]:
        raise ValueError("ProspectiveExecutingSourceClosureMissing")
    return body
