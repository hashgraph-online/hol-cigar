"""Join raw feature observations to verified distribution artifacts before promotion.

Only call this code with a comparison freshly derived from the two builds. A
matching registration digest establishes identity, never independent admission.
"""

from __future__ import annotations

import hashlib
import re

import context_feature_qualification as raw
from release_lib import ReleaseError, canonical_json_bytes

CONTROL_COMMIT = "830f936742088a7e39c5b5dd666e2f5b02415fde"  # v0.14.0
TARGETS = {
    "aarch64-apple-darwin": "darwin-arm64",
    "x86_64-unknown-linux-gnu": "linux-x64-gnu",
    "x86_64-pc-windows-msvc": "win32-x64",
}
REQUIRED_HOSTS = ("aarch64-apple-darwin", "x86_64-unknown-linux-gnu")
WINDOWS = "x86_64-pc-windows-msvc"
WINDOWS_CHECK = "Windows-storage-and-24h-mixed-load"
TELEMETRY_CHECK = "telemetry-overhead-and-bounded-outage"
DARWIN = "aarch64-apple-darwin"
FINAL_ARTIFACT = "final-artifact-reproducibility-signatures-and-distribution"
SCHEDULE = {
    "uninterrupted": (72 * 3600, 0, "72h-MacARM-and-Linux-uninterrupted"),
    "recovery": (24 * 3600, 23, "24h-MacARM-and-Linux-recovery-and-23-restarts"),
}
INSTALLED_CHECKS = (
    "all-seven-installed-platforms",
    "PROV-independent-parser-and-restricted-lineage",
    "three-clean-installed-apps-positive-and-negative",
)

# December 29 scope decision for the 0.15.0 SDK distribution. This list is
# intentionally independent of PENDING. A new requirement must block assembly.
SDK_015_DEFERRED = (
    "authority-evidence-and-API-raw-replay",
    "72h-MacARM-and-Linux-uninterrupted",
    "24h-MacARM-and-Linux-recovery-and-23-restarts",
    "Windows-storage-and-24h-mixed-load",
    "OS-lifetime-and-independent-clock-suspend-custody",
    "matched-014-runtime-eight-paired-cohorts-and-latency-RSS-nonregression",
    "fairness-and-overload-progress",
    "retrieval-independent-rights-exposure-power-budget-citation-closure",
    "durable-independent-trace-artifact-environment-and-acknowledged-recovery",
    "telemetry-overhead-and-bounded-outage",
    "delta-ingestion-authority-and-withdrawal",
    "preregistration-time-and-independence",
)


def require(value, message):
    if not value:
        raise ReleaseError(message)


def sdk_015_scope():
    return {
        "schema": "cigar.context-sdk-distribution-scope.v1",
        "version": "0.15.0",
        "scope": "installed-sdk-distribution",
        "decision_date": "2026-12-29",
        "verified_feature_checks": list(INSTALLED_CHECKS),
        "deferred_feature_checks": list(SDK_015_DEFERRED),
        "full_feature_qualification": False,
        "signed_verification_required": True,
    }


def assess_sdk_015(comparison, installed):
    """Apply the distribution decision only to a fresh, package-only replay."""
    result = assessment(comparison, installed)
    require(
        comparison["status"] == "identical"
        and comparison["independent_builds"] == 2
        and len(comparison["artifacts"]) == 11
        and set(comparison["candidate_receipts_sha256"]) == {"first", "second"}
        and result["completed_checks"] == list(INSTALLED_CHECKS)
        and result["registration_sha256"] is None
        and not result["numerical_studies"]
        and sorted(result["assembly_blockers"]) == sorted(SDK_015_DEFERRED)
        and sorted(result["pending_required_checks"])
        == sorted((*SDK_015_DEFERRED, FINAL_ARTIFACT))
        and result["release_qualified"] is False,
        "0.15.0 SDK scope requires all installed checks and exactly the documented deferrals",
    )
    # Preserve every full-plan result, including its twelve original blockers.
    return {**result, "qualification_scope": sdk_015_scope()}


def bind_registration(record, comparison):
    """A self-consistent alternate build cannot supply evidence for this release."""
    require(
        record["candidate_commit"] == comparison["source_commit"],
        "feature studies refer to another commit",
    )
    require(record["studies"], "empty feature registration")
    identities = record["identities"]
    endurance_sources = {}
    for study in record["studies"]:
        candidate = identities[study["candidate"]]
        control = identities[study["control"]]
        require(
            candidate["source_commit"] == comparison["source_commit"]
            and control["source_commit"] == CONTROL_COMMIT
            and candidate["platform"] == control["platform"],
            "wrong feature candidate, platform or 0.14.0 control",
        )
        target = TARGETS[candidate["platform"]]
        if study["kind"] == "windows":
            descriptor = study["directory"] + "/mixed/candidate.json"
            require(
                candidate["platform"] == WINDOWS
                and record["files"].get(descriptor)
                in comparison["candidate_receipts_sha256"].values(),
                "Windows study does not use a verified candidate descriptor",
            )
        if study["kind"] in {"memory", "broker", "clock"}:
            # One root may have three reducers. Do not mix the same
            # observations under different candidate/control identities.
            pair = (study["candidate"], study["control"])
            require(
                endurance_sources.setdefault(study["directory"], pair) == pair,
                "endurance root has conflicting identities",
            )
        platform = comparison["platform_artifacts"][target]
        for role, key in (
            ("worker", f"native/{target}/"),
            ("python_archive", ".whl"),
            ("node_archive", ".tgz"),
        ):
            matches = [
                digest
                for name, digest in platform.items()
                if (name.startswith(key) if role == "worker" else name.endswith(key))
            ]
            require(
                matches == [record["files"][candidate["artifacts"][role]]],
                f"{target} feature {role} differs from the installed distribution",
            )


def join_endurance(parts, platform, study):
    """Use projected and primary transcript identities, not operator cell names."""
    if study == "windows-mixed":
        require(platform == WINDOWS, "wrong Windows study platform")
        seconds, replacements = 24 * 3600, 0
    else:
        seconds, replacements, _ = SCHEDULE[study]
    memory, clock, broker = (parts[k] for k in ("memory", "clock", "broker"))
    inputs = clock["inputs_sha256"]
    require(
        inputs["process-observations.jsonl"] == memory["observations_sha256"]
        and inputs["observations.jsonl"] == broker["observations_sha256"]
        and clock["primary_records"] == broker["observation_records"]
        and clock["projected_process_records"] == memory["observation_records"]
        and broker["maintenance"] == memory["maintenance"]
        and broker["elapsed_seconds"] == memory["elapsed_seconds"],
        "endurance reducers did not observe the same run",
    )
    require(
        memory["platform"] == platform and memory["study"] == study,
        "endurance platform or study drift",
    )
    return (
        memory["purpose"] == "acceptance"
        and memory["memory_and_cadence_qualified"] is True
        and memory["persistent_processes_plateau_passed"] is True
        and memory["worker_replacements"] == replacements
        and memory["maintenance"].get("restart", 0) == replacements
        and memory["elapsed_seconds"] >= seconds
        and memory["peak_aggregate_rss_bytes"] < 2 * 1024**3
        and memory["maximum_unexplained_gap_seconds"] <= 5
        and broker["maximum_unexplained_gap_seconds"] <= 5
        and clock["clock_consistency_passed"] is True
        and clock["wall_clock_reversed"] is False
    )


def check_binding(binding, comparison, platform):
    require(
        binding["target"] == platform
        and binding["candidate_sha256"]
        in comparison["candidate_receipts_sha256"].values()
        and binding["source_commit"] == comparison["source_commit"]
        and binding["tree"] == comparison["tree"]
        and binding["source_archive_sha256"] == comparison["source_archive"]["sha256"],
        f"{platform} installed replay refers to another distribution",
    )


def windows_result(result, comparison):
    """Join the independent operation and store replay to the source-bound broker journal."""
    installed = result["installed"]
    check_binding(installed["binding"], comparison, WINDOWS)
    broker = result["broker"]
    operations = installed["operations"]
    require(
        operations["total_cycles"] == broker["total_cycles"]
        and operations["maintenance"] == broker["maintenance"],
        "Windows operation replay differs from broker observations",
    )
    faults = installed["faults"]
    return (
        installed["diagnostic"] is False
        and installed["windows_checks_passed"] is True
        and faults["windows_matrix"] is True
        and faults["disk_full"] is True
        and set(faults["verified_stores"]) == {"sqlite-checkpoint.v1", "sqlite-rows.v1"}
        and all("recovered" in stores for stores in faults["verified_stores"].values())
        and join_endurance(
            {
                "memory": installed["memory"],
                "clock": installed["clocks"],
                "broker": broker,
            },
            WINDOWS,
            "windows-mixed",
        )
    )


def telemetry_result(result, comparison):
    baseline, study = result["feasibility"], result["study"]
    check_binding(study["binding"], comparison, DARWIN)
    require(
        baseline["kind"] == "feasibility"
        and study["kind"] == "study"
        and baseline["binding"] == study["binding"]
        and baseline["plan_sha256"] == study["plan_sha256"],
        "unpaired or mismatched telemetry cohorts",
    )
    estimates = study["numerics"]["comparisons"]
    return (
        study["paired_checks_passed"] is True
        and study["numerics"]["numerical_criteria_satisfied"] is True
        and len(study["cells"]) == 24
        and len(estimates) == 48
        and all(row["strictly_below_five_percent"] is True for row in estimates)
        and {(row["mode"], row["slot"], row["operation"]) for row in estimates}
        == {
            (mode, slot, operation)
            for mode in ("healthy", "outage")
            for slot in range(12)
            for operation in ("compile", "forget")
        }
    )


def study_results(studies, comparison=None):
    groups = {}
    numerical = {}
    completed = []
    bindings = {}
    for row in studies:
        kind, platform, cell = row["kind"], row["platform"], row["raw_cell"]
        result = row["reducer_result"]
        if kind == "windows":
            require(
                platform == WINDOWS and comparison is not None, "unbound Windows study"
            )
            passed = windows_result(result, comparison)
            bindings[kind] = result["installed"]["binding"]
            numerical[row["id"]] = passed
            if passed:
                completed.append(WINDOWS_CHECK)
        if kind == "telemetry":
            require(
                platform == DARWIN and comparison is not None, "unbound telemetry study"
            )
            passed = telemetry_result(result, comparison)
            bindings[kind] = result["study"]["binding"]
            numerical[row["id"]] = passed
            if passed:
                completed.append(TELEMETRY_CHECK)
        if kind in {"memory", "clock", "broker"} and cell in SCHEDULE:
            group = groups.setdefault((platform, cell), {})
            require(kind not in group, "duplicate endurance input")
            group[kind] = result
        if kind == "retrieval":
            numerical[row["id"]] = (
                result["purpose"] == "held-out"
                and result["numerical_gates_passed"] is True
                and not result["safety_violations"]
            )
        if kind == "durable":
            numerical[row["id"]] = (
                result["purpose"] == "acceptance"
                and result["primary_matrix_complete"] is True
                and result["numeric_gates_passed"] is True
            )
    if len(bindings) == 2:
        left, right = bindings["windows"], bindings["telemetry"]
        require(
            left["candidate_sha256"] == right["candidate_sha256"]
            and left["archives"]["node"] == right["archives"]["node"]
            and left["members_sha256"]["node"] == right["members_sha256"]["node"],
            "Windows and telemetry used different candidate or npm bytes",
        )
    cells = []
    used = set()
    for study, (_, _, dimension) in SCHEDULE.items():
        qualifying = []
        for platform in REQUIRED_HOSTS:
            parts = groups.get((platform, study), {})
            missing = sorted({"memory", "clock", "broker"} - parts.keys())
            passed = False
            if not missing:
                passed = join_endurance(parts, platform, study)
                for kind in ("memory", "broker"):
                    digest = parts[kind]["observations_sha256"]
                    require(digest not in used, "reused endurance observations")
                    used.add(digest)
            cells.append(
                {
                    "study": study,
                    "platform": platform,
                    "missing_replays": missing,
                    "cadence_and_memory_passed": passed,
                }
            )
            if passed:
                qualifying.append(platform)
        if tuple(qualifying) == REQUIRED_HOSTS:
            completed.append(dimension)
    return completed, cells, numerical


def registered_studies(directory, registration_sha256, comparison):
    require(
        (directory is None) == (registration_sha256 is None),
        "feature evidence and its externally bound registration SHA-256 must be supplied together",
    )
    if directory is None:
        return []
    require(
        re.fullmatch("[0-9a-f]{64}", registration_sha256),
        "invalid feature registration digest",
    )
    result = raw.assess(
        directory,
        registration_sha256,
        check_registration=lambda record: bind_registration(record, comparison),
    )
    require(
        result["candidate_commit"] == comparison["source_commit"]
        and result["registration_sha256"] == registration_sha256,
        "feature assessment identity mismatch",
    )
    return result["studies"]


def verify_parser_receipt(corpus, expected, result):
    """Recheck the package job's independent reader output against the frozen corpus.

    The package job always executes both parsers. Readback needs no SDK or parser
    installation. Recompute the named record counts and require byte-for-byte
    matching JSON and Turtle serializations for all three access contexts.
    """
    golden = raw.decode(expected)
    counts = {}
    require(
        raw.decode(corpus) == golden
        and set(golden) == {"context", "host_full", "host_subset"},
        "PROV serialization differs from the reviewed mapping",
    )
    for name, row in golden.items():
        record = raw.decode(row["json"].encode())
        counts[name] = {
            k: len(record[k])
            for k in (
                "entity",
                "activity",
                "agent",
                "wasDerivedFrom",
                "used",
                "wasGeneratedBy",
                "wasAssociatedWith",
            )
        }
        # Triple counts measured by the locked independent reader on prov-v1.
        counts[name]["rdf_triples"] = {
            "context": 41,
            "host_full": 46,
            "host_subset": 25,
        }[name]
    require(
        canonical_json_bytes(result)
        == canonical_json_bytes(
            {
                "schema": "cigar.installed-prov-reader.v1",
                "passed": True,
                "actual_sha256": hashlib.sha256(corpus).hexdigest(),
                "expected_sha256": hashlib.sha256(expected).hexdigest(),
                "parser_versions": {"prov": "3.2.2", "rdflib": "7.6.0"},
                "cases": counts,
                "input_stable": True,
                "release_qualified": False,
                "publisher_authenticated": False,
            }
        ),
        "independent PROV reader output differs from the installed corpus",
    )


def installed_result(comparison, cells, provenance, targets, runtimes, journeys):
    """Only called after replay of all raw installation, app and authority logs."""
    required = {(target, runtime) for target in targets for runtime in runtimes}
    require(
        len(required) == 14
        and len(cells) == len(provenance) == len(required)
        and {(c["platform"], c["runtime"]) for c in cells} == required,
        "incomplete or duplicate installed feature cells",
    )
    for cell, prov in zip(cells, provenance, strict=True):
        target = cell["platform"]
        require(
            cell["versions"] == runtimes[cell["runtime"]]
            and cell["artifacts"] == comparison["platform_artifacts"][target]
            and all(
                cell[k] == prov[k]
                for k in ("platform", "runtime", "versions", "artifacts")
            )
            and set(cell["reference_apps"]) == set(journeys)
            and set(prov["consumers"]) == {"npm", "wheel", "sdist"}
            and cell["offline_comparisons"] == 516,
            "installed feature matrix drift",
        )
    return {
        "platforms": sorted(targets),
        "runtime_pairs": sorted(runtimes),
        "installations": len(cells),
        "offline_comparisons": sum(c["offline_comparisons"] for c in cells),
        "reference_runs": sum(len(c["reference_apps"]) for c in cells),
        "prov_consumers": sum(len(c["consumers"]) for c in provenance),
        "cells_sha256": hashlib.sha256(canonical_json_bytes(cells)).hexdigest(),
        "prov_cells_sha256": hashlib.sha256(
            canonical_json_bytes(provenance)
        ).hexdigest(),
    }


def assembly_requirements(completed, numerical, has_studies):
    """The signed payload cannot contain its own signature or public readback."""
    required = set(raw.PENDING)
    require(
        FINAL_ARTIFACT in required
        and set(completed) < required
        and len(set(completed)) == len(completed)
        and FINAL_ARTIFACT not in completed,
        "invalid or premature release check",
    )
    pending = [item for item in raw.PENDING if item not in completed]
    blockers = [item for item in pending if item != FINAL_ARTIFACT]
    return {
        "completed_checks": completed,
        "pending_required_checks": pending,
        "assembly_blockers": blockers,
        "feature_checks_for_assembly_passed": (
            not blockers
            and has_studies
            and bool(numerical)
            and all(value is True for value in numerical.values())
        ),
        "release_qualified": False,
    }


def assessment(comparison, installed, directory=None, registration_sha256=None):
    """Reduce observations here. Never read a supplied approval or assessment JSON."""
    studies = registered_studies(directory, registration_sha256, comparison)
    completed, cells, numerical = study_results(studies, comparison)
    if installed is not None:
        require(
            installed["installations"] == 14
            and installed["offline_comparisons"] == 7224
            and installed["reference_runs"] == 84
            and installed["prov_consumers"] == 42,
            "incomplete package gate inputs",
        )
        completed.extend(INSTALLED_CHECKS)
    return {
        "schema": "cigar.release-feature-assessment.v1",
        "source_commit": comparison["source_commit"],
        "tree": comparison["tree"],
        "candidate_receipts_sha256": comparison["candidate_receipts_sha256"],
        "registration_sha256": registration_sha256,
        "installed": installed,
        "endurance": cells,
        "numerical_studies": numerical,
        **assembly_requirements(completed, numerical, bool(studies)),
    }
