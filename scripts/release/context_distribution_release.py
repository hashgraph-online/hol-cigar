#!/usr/bin/env python3
"""Assemble and verify the complete, qualified local CIGAR distribution."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from email.parser import BytesParser
import errno
import gzip
import hashlib
import io
import json
import ntpath
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from urllib.parse import quote
from urllib.request import Request, urlopen

import check_python_coverage
import context_distribution as distribution
import context_platforms
import context_release_assessment as features
import context_sdk_beta as legacy
import context_sdk_inputs
from qualify_context_distribution import (
    PROTOBUF_VERSIONS,
    PROV_FILES,
    REFERENCE_JOURNEYS,
    RUNTIMES,
    replay_reference_apps,
    validate_windows_node_tests,
)
from context_sdk_cases import build_cases
from release_lib import (
    ReleaseError,
    canonical_json_bytes,
    load_json,
    load_json_bytes,
    reject_evidence_directory,
)

ROOT = distribution.ROOT
require = distribution.require


class DistributionProfile(legacy.ReleaseProfile):
    @property
    def schema(self) -> str:
        return "cigar.context-sdk-distribution-release.v1"

    @property
    def payloads(self) -> set[str]:
        return distribution.artifact_names(set(context_platforms.platforms())) | {
            "qualification-evidence.tar.gz",
            "sbom.cdx.json",
            "sbom.spdx.json",
            "RELEASE_NOTES.md",
        }


PROFILE = DistributionProfile(
    distribution.VERSION,
    distribution.VERSION,
    "stable",
    legacy.REPO + "/.github/workflows/context-sdk-release.yml",
    "release-manifest.json",
    f"docs/release/context-sdk-{distribution.VERSION}-notes.md",
)


def raw_json(files: dict[str, bytes], name: str):
    require(name in files, f"missing retained qualification input: {name}")
    return load_json_bytes(files[name], name)


def check_logs(
    files: dict[str, bytes], prefix: str, checks: list, expected: dict[str, int]
) -> None:
    require(
        {item["name"] for item in checks} == expected.keys()
        and len(checks) == len(expected),
        "required qualification checks missing",
    )
    for item in checks:
        require(
            item["exit_code"] == item["expected_exit"] == expected[item["name"]],
            "qualification check failed",
        )
        for stream in ("stdout", "stderr"):
            content = files[f"{prefix}{item['name']}.{stream}"]
            require(
                {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
                == item[stream],
                "qualification log changed",
            )


def validate_qualification(
    files: dict[str, bytes], prefix: str, candidate: dict, key: str, runtime: str
) -> dict:
    report = raw_json(files, prefix + "qualification.json")
    prepared = raw_json(files, prefix + "prepare.json")
    require(
        report.get("schema") == "cigar.context-distribution-qualification.v1"
        and report.get("status") == "passed"
        and report.get("diagnostic") is False,
        "invalid installed qualification",
    )
    require(
        prepared.get("schema") == "cigar.context-distribution-install.v1"
        and prepared.get("status") == "installed-tests-passed"
        and prepared.get("diagnostic") is False
        and all(
            prepared[field] == report[field]
            for field in ("platform", "runtime", "versions")
        ),
        "invalid retained installation",
    )
    require(
        report["platform"] == key
        and report["runtime"] == runtime
        and report["versions"] == RUNTIMES[runtime],
        "installed runtime/platform mismatch",
    )
    require(
        report["source_binding"]
        == prepared["source_binding"]
        == candidate["source_binding"]
        and report["candidate_artifacts"]
        == prepared["candidate_artifacts"]
        == candidate["artifacts"]
        and report.get("platform_artifacts")
        == prepared.get("platform_artifacts")
        == distribution.platform_artifacts(candidate, key),
        "installed qualification refers to different source or archives",
    )
    install_names = {
        f"{kind}-{check}": 0
        for kind in ("wheel", "sdist")
        for check in ("venv", "install", "dependencies", "tests", "legacy-entrypoint")
    }
    install_names.update(
        {"npm-install": 0, "npm-dependencies": 0, "npm-installed-tests": 0}
    )
    if distribution.VERSION == "0.15.0":
        install_names.update(
            {
                "python-inputs-venv": 0,
                "python-inputs-install": 0,
                "npm-test-dependencies-install": 0,
            }
        )
    require(
        prepared["checks"] == report["installation_checks"],
        "retained installation checks differ",
    )
    check_logs(files, prefix + "logs/", report["installation_checks"], install_names)
    if distribution.VERSION == "0.15.0" and key == "win32-x64":
        validate_windows_node_tests(
            files[prefix + "logs/npm-installed-tests.stdout"].decode("utf-8")
        )
    if distribution.VERSION == "0.15.0":
        require(
            all(prefix + name in files for name in PROV_FILES)
            and prepared.get("prov_files")
            == report.get("prov_files")
            == {
                name: {
                    "sha256": hashlib.sha256(files[prefix + name]).hexdigest(),
                    "bytes": len(files[prefix + name]),
                }
                for name in PROV_FILES
            },
            "retained PROV corpus or test log differs from the installed receipt",
        )
        reference = raw_json(files, prefix + "reference-offline/reference.json")
        prepared_bytes = files[prefix + "prepare.json"]
        require(
            reference["prepare"]
            == {
                "bytes": len(prepared_bytes),
                "sha256": hashlib.sha256(prepared_bytes).hexdigest(),
            },
            "reference apps tested a different installation",
        )
        app_policy = reference["network_policy"]
        if key.startswith("darwin-"):
            require(
                app_policy["kind"] == "macos-sandbox-broker-loopback"
                and app_policy["provider_calls"] == 0
                and len(app_policy["probes"]) == 1
                and app_policy["probes"][0]["address"] == "1.1.1.1"
                and app_policy["probes"][0]["denied"] is True
                and app_policy["probes"][0]["errno"] in (1, 13),
                "macOS reference apps lack external network denial",
            )
        else:
            require(
                app_policy == report["network_policy"],
                "reference apps used a different network policy",
            )
        check_logs(
            files,
            prefix + "reference-offline/logs/",
            reference["checks"],
            dict.fromkeys(REFERENCE_JOURNEYS, 0),
        )
        journals = {
            name: raw_json(files, prefix + f"reference-offline/logs/{name}.stdout")
            for name in REFERENCE_JOURNEYS
        }
        require(
            canonical_json_bytes(replay_reference_apps(journals))
            == canonical_json_bytes(reference["apps"])
            == canonical_json_bytes(report.get("reference_apps")),
            "retained reference application results differ",
        )
    receipts = report["runtime_dependencies"]
    require(
        receipts == prepared["runtime_dependencies"]
        and set(receipts) == {"wheel", "sdist", "npm"},
        "runtime dependency evidence differs or is missing",
    )
    for kind, receipt in receipts.items():
        require(
            receipt == raw_json(files, prefix + f"logs/{kind}-dependencies.stdout"),
            "runtime dependencies differ from installed metadata",
        )
        require(
            receipt["schema"] == "cigar.installed-runtime-dependencies.v1"
            and receipt["version"] == distribution.VERSION,
            "runtime dependency receipt identity mismatch",
        )
        if kind != "npm":
            require(
                receipt["name"] == "hol-cigar"
                and receipt["ecosystem"] == "pypi"
                and [(row["name"], row["version"]) for row in receipt["components"]]
                == [("protobuf", PROTOBUF_VERSIONS[runtime])],
                "Python dependency qualification missed its minimum/current bound",
            )
    offline_names = {
        f"{kind}-{check}": (1 if check == "missing-worker" else 0)
        for kind in ("wheel", "sdist", "npm")
        for check in (
            "offline-oracle",
            "doctor",
            "demo",
            "shared-views",
            "missing-worker",
        )
    }
    check_logs(files, prefix + "offline/logs/", report["offline_checks"], offline_names)
    cases = raw_json(files, prefix + "cases.json")
    for name in ("cases", "programs"):
        content = files[prefix + name + ".json"]
        require(
            prepared[name]
            == {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()},
            "retained installation input changed",
        )
    require(
        cases == build_cases(ROOT),
        "retained cases differ from the authored and seeded qualification suite",
    )
    oracle = raw_json(files, prefix + "offline/rust-oracle.json")
    require(
        len(cases) == len(oracle) == report["cases"] == 172
        and report["comparisons"] == 516,
        "installed oracle comparison count mismatch",
    )
    require(
        report["rust_successes"] == sum("snapshot" in row for row in oracle)
        and report["expected_errors"] == sum("error" in row for row in oracle),
        "oracle outcome counters differ",
    )
    policy = raw_json(files, prefix + "offline/network-policy.json")
    expected_policy = (
        "macos-sandbox-deny-network"
        if key.startswith("darwin-")
        else (
            "linux-network-namespace-none"
            if key.startswith("linux-")
            else "windows-outbound-program-firewall"
        )
    )
    addresses = {"1.1.1.1", "127.0.0.1"} if key.startswith("darwin-") else {"1.1.1.1"}
    require(
        policy == report["network_policy"]
        and policy["kind"] == expected_policy
        and policy["provider_calls"] == 0
        and len(policy["probes"]) == len(addresses)
        and {row["address"] for row in policy["probes"]} == addresses
        and all(row["denied"] is True for row in policy["probes"]),
        "missing offline policy evidence",
    )
    # errno values are platform-specific; these are the values recorded by the
    # corresponding hosted OS, independent of the verifier's own platform.
    allowed_errors = (
        {1, 13}
        if key.startswith("darwin-")
        else (
            {1, 13, 101}
            if key.startswith("linux-")
            else {None, errno.EACCES, errno.EPERM, errno.ETIMEDOUT, 10013, 10060}
        )
    )
    require(
        all(row["errno"] in allowed_errors for row in policy["probes"]),
        "probe did not demonstrate OS network denial",
    )
    if key == "win32-x64":
        state = policy["verified_rules"]
        require(
            len(state["profiles"]) == 3
            and all(row["Enabled"] is True for row in state["profiles"]),
            "Windows firewall profiles were not enabled",
        )
        blocked = {
            ntpath.normcase(row["Program"])
            for row in state["rules"]
            if row["Enabled"] == "True"
            and row["Action"] == "Block"
            and row["Direction"] == "Outbound"
        }
        programs = raw_json(files, prefix + "programs.json")
        require(
            bool(programs) and {ntpath.normcase(name) for name in programs} <= blocked,
            "Windows firewall did not cover all consumer programs",
        )
    results, demos = [], []
    for kind in ("wheel", "sdist", "npm"):
        actual = raw_json(files, prefix + f"offline/logs/{kind}-offline-oracle.stdout")
        require(
            len(actual["results"]) == len(oracle),
            "retained consumer result count mismatch",
        )
        for item, expected in zip(actual["results"], oracle, strict=True):
            require(
                ({"snapshot": item["snapshot"]} if "snapshot" in item else item)
                == expected,
                "retained SDK result differs from native oracle",
            )
        require(
            actual["exports"] == report["legacy_exports"][kind],
            "retained export inventory mismatch",
        )
        doctor = raw_json(files, prefix + f"offline/logs/{kind}-doctor.stdout")
        require(
            doctor["status"] == "ready"
            and doctor["compile_verified"] is True
            and doctor["capabilities"]["requires_hol_services"] is False,
            "installed diagnostic failed",
        )
        demo = raw_json(files, prefix + f"offline/logs/{kind}-demo.stdout")
        require(
            demo["status"] == "passed"
            and demo["reviewer"] == "scripted-fixture"
            and demo["checks"] == report["full_workflow_checks"]
            and len(demo["checks"]) >= 13,
            "complete installed workflow missing",
        )
        shared = raw_json(files, prefix + f"offline/logs/{kind}-shared-views.stdout")
        expected_shared = {
            "schema": "cigar.shared-views-example.v1",
            "status": "passed",
            "agents": 5,
            "workers": 1,
            "indexed_documents": 6,
            "released": 50,
            "missing_review_abstentions": 50,
            "reviewer": "scripted-fixture",
            "requires_hol_services": False,
        }
        require(
            canonical_json_bytes(shared)
            == canonical_json_bytes(expected_shared)
            == canonical_json_bytes(report.get("shared_view_workflow")),
            "installed shared-view workflow evidence mismatch",
        )
        missing = raw_json(files, prefix + f"offline/logs/{kind}-missing-worker.stdout")
        require(
            missing["error_code"] == "WorkerUnavailable"
            and missing["compile_verified"] is False
            and "PRIVATE_MISSING_WORKER" not in json.dumps(missing),
            "missing-worker control failed",
        )
        results.append(actual["results"])
        demos.append(demo)
    require(
        results[0] == results[1] == results[2] and demos[0] == demos[1] == demos[2],
        "cross-language behavior mismatch",
    )
    return report


def make_sbom(
    first: Path,
    candidate: dict,
    qualifications: list[dict],
    *,
    inventories: dict | None = None,
    archives: Path | None = None,
) -> dict:
    components = {}
    dependencies: dict[str, set[str]] = {}
    for key in candidate["platforms"]:
        directory = first / "workers" / key / "native" / key
        inventory = (
            inventories[key]
            if inventories is not None
            else load_json(directory / "dependencies.json")
        )
        for package in inventory:
            purl = f"pkg:cargo/{package['name']}@{package['version']}"
            require(
                bool(package["license"]), "native dependency lacks license evidence"
            )
            components[purl] = {
                "bom-ref": purl,
                "type": "library",
                "name": package["name"],
                "version": package["version"],
                "purl": purl,
                "licenses": [{"expression": package["license"]}],
            }
            dependencies.setdefault(purl, set()).update(package.get("dependencies", []))
    archives = archives or first / "artifacts"
    npm_files = distribution.archive_files(
        archives / f"hol-org-cigar-{distribution.VERSION}.tgz"
    )
    npm = json.loads(npm_files["package/package.json"])
    wheel_name = next(name for name in candidate["artifacts"] if name.endswith(".whl"))
    wheel = distribution.archive_files(archives / wheel_name)
    metadata = BytesParser().parsebytes(
        next(
            value
            for name, value in wheel.items()
            if name.endswith(".dist-info/METADATA")
        )
    )
    contracts = {
        "pypi": (
            metadata["Name"],
            metadata["Version"],
            metadata.get_all("Requires-Dist") or [],
            metadata["License-Expression"],
        ),
        "npm": (
            npm["name"],
            npm["version"],
            npm.get("dependencies", {}),
            npm["license"],
        ),
    }
    require(
        bool(qualifications), "SBOM requires actual installed dependency resolutions"
    )
    for qualification in qualifications:
        for kind, receipt in qualification["runtime_dependencies"].items():
            ecosystem = receipt["ecosystem"]
            name, version, requirements, license_expression = contracts[ecosystem]
            require(
                (receipt["name"], receipt["version"], receipt["requirements"])
                == (name, version, requirements),
                "installed dependencies differ from artifact metadata",
            )
            root = f"pkg:{ecosystem}/{quote(name, safe='/')}@{version}"
            components[root] = {
                "bom-ref": root,
                "type": "library",
                "name": name,
                "version": version,
                "purl": root,
                "licenses": [{"expression": license_expression}],
                "properties": [
                    {
                        "name": "cigar:declared-dependencies",
                        "value": json.dumps(requirements, sort_keys=True),
                    }
                ],
            }
            dependencies.setdefault(root, set()).add(
                f"pkg:cargo/{distribution.context_native_sources.CONTEXT}@{distribution.VERSION}"
            )
            expected = (
                set(requirements)
                if ecosystem == "npm"
                else {
                    re.split(r"[ <>=!~;\[]", value, maxsplit=1)[0]
                    for value in requirements
                }
            )
            require(
                {item["name"] for item in receipt["components"]} == expected
                and len(receipt["components"]) == len(expected),
                "installed dependency inventory does not match archive requirements",
            )
            for package in receipt["components"]:
                require(
                    bool(package["license"]),
                    "SDK dependency lacks installed license evidence",
                )
                if ecosystem == "npm":
                    require(
                        package["version"] == requirements[package["name"]],
                        "npm resolved dependency differs from archive requirement",
                    )
                # These are reviewed metadata spellings, not assumed package versions.
                licenses = {
                    "3-Clause BSD License": "BSD-3-Clause",
                    "BSD-3-Clause": "BSD-3-Clause",
                    "Apache-2.0": "Apache-2.0",
                    "(Apache-2.0 AND BSD-3-Clause)": "(Apache-2.0 AND BSD-3-Clause)",
                }
                require(
                    package["license"] in licenses,
                    "SDK dependency license requires review",
                )
                purl = f"pkg:{ecosystem}/{quote(package['name'], safe='/')}@{package['version']}"
                dependencies[root].add(purl)
                if purl not in components:
                    components[purl] = {
                        "bom-ref": purl,
                        "type": "library",
                        "name": package["name"],
                        "version": package["version"],
                        "purl": purl,
                        "licenses": [{"expression": licenses[package["license"]]}],
                        "properties": [],
                    }
                properties = components[purl]["properties"]
                properties.append(
                    {
                        "name": "cigar:qualified-environment",
                        "value": json.dumps(
                            {
                                "platform": qualification["platform"],
                                "runtime": qualification["runtime"],
                                "consumer": kind,
                                "metadata_sha256": package["metadata_sha256"],
                                **(
                                    {"integrity": package["integrity"]}
                                    if "integrity" in package
                                    else {"record_sha256": package["record_sha256"]}
                                ),
                            },
                            sort_keys=True,
                        ),
                    }
                )
    require(
        all(
            value in components for values in dependencies.values() for value in values
        ),
        "SBOM dependency edge has no component",
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [components[key] for key in sorted(components)],
        "dependencies": [
            {"ref": key, "dependsOn": sorted(values)}
            for key, values in sorted(dependencies.items())
        ],
        "metadata": {
            "properties": [
                {
                    "name": "cigar:scope",
                    "value": "Native runtime closure for the qualified platform set and SDK runtime dependencies; excludes build tools and operating-system libraries.",
                }
            ]
        },
    }


def advisories(sbom: dict) -> dict:
    queries = []
    for item in sbom["components"]:
        if item["name"] == "hol-cigar":
            continue
        ecosystem = (
            "crates.io"
            if item["purl"].startswith("pkg:cargo/")
            else ("PyPI" if item["purl"].startswith("pkg:pypi/") else "npm")
        )
        queries.append(
            {
                "package": {"name": item["name"], "ecosystem": ecosystem},
                "version": item["version"],
            }
        )
    request = Request(
        "https://api.osv.dev/v1/querybatch",
        canonical_json_bytes({"queries": queries}),
        {"Content-Type": "application/json"},
    )
    # The request targets the literal OSV HTTPS endpoint; SBOM values are only JSON body data.
    with urlopen(request, timeout=60) as response:  # fmt: skip # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        result = json.load(response)
    require(
        len(result["results"]) == len(queries),
        "incomplete dependency advisory response",
    )
    findings = [
        query
        for query, row in zip(queries, result["results"], strict=True)
        if row.get("vulns")
    ]
    require(not findings, "runtime dependency advisories require review before release")
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "queries": queries,
        "response": result,
        "findings": findings,
        "limitation": "Public package/version advisory lookup; not a source security audit or absence guarantee.",
    }


def assess_feature_evidence(directory: Path, registration_sha256: str) -> dict:
    """Replay raw partial evidence separately; never bypass the release boundary."""
    from context_feature_qualification import assess

    return assess(directory, registration_sha256)


def require_feature_release_qualification(
    comparison=None, installed=None, directory=None, registration_sha256=None
) -> dict | None:
    """Recompute the decision. Never accept a supplied pass or a version waiver."""
    if distribution.VERSION != "0.15.0":
        return None
    require(
        comparison is not None and installed is not None,
        "CIGAR 0.15.0 feature qualification is unavailable without verified feature evidence. "
        "The legacy installed compatibility matrix cannot qualify this scope.",
    )
    result = features.assessment(comparison, installed, directory, registration_sha256)
    print(json.dumps(result, sort_keys=True, allow_nan=False), flush=True)
    pending = result["pending_required_checks"]
    failed = [key for key, passed in result["numerical_studies"].items() if not passed]
    require(
        directory is not None
        and registration_sha256 is not None
        and pending == [features.FINAL_ARTIFACT]
        and set(result["completed_checks"])
        == set(features.raw.PENDING) - {features.FINAL_ARTIFACT}
        and not failed
        and result["feature_checks_for_assembly_passed"] is True,
        f"CIGAR 0.15.0 feature qualification is unavailable for {comparison['source_commit']}. "
        f"Verified {len(result['completed_checks'])} feature checks. "
        f"Pending ({len(pending)}): {', '.join(pending)}. "
        f"{len(result['assembly_blockers'])} checks remain before assembly. "
        "Signed distribution verification follows assembly. "
        + (f"Failed numerical studies: {', '.join(failed)}. " if failed else "")
        + ("Missing raw study registration. " if directory is None else "")
        + "See docs/release/context-sdk-0.15.0-feature-evidence.md. "
        "The legacy installed compatibility matrix cannot qualify this scope.",
    )
    return result


def distribution_decision(comparison, installed, directory, registration_sha256):
    """Use the 0.15.0 package scope only when no external study was supplied."""
    if (
        distribution.VERSION == PROFILE.version == "0.15.0"
        and directory is None
        and registration_sha256 is None
    ):
        result = features.assess_sdk_015(comparison, installed)
        print(json.dumps(result, sort_keys=True, allow_nan=False), flush=True)
        return result
    # A supplied study must pass the original requirements. A failed or partial
    # registration must never fall back to the narrower SDK decision.
    return require_feature_release_qualification(
        comparison, installed, directory, registration_sha256
    )


def check_release_decision(document, recorded, decision, notes, reviewed_notes):
    require(
        canonical_json_bytes(document.get("qualification_scope"))
        == canonical_json_bytes(decision.get("qualification_scope"))
        and notes == reviewed_notes,
        "release scope or published notes differ from the verified package evidence",
    )
    require(
        recorded == canonical_json_bytes(decision),
        "retained feature decision differs from fresh replay",
    )


def installed_evidence(root: Path, candidate: dict):
    for key in candidate["platforms"]:
        for runtime in RUNTIMES:
            directory = root / f"context-installed-{key}-{runtime}"
            files = {}
            for path in sorted(directory.rglob("*")):
                if path.is_file():
                    distribution.file_record(path)
                    files[path.relative_to(directory).as_posix()] = path.read_bytes()
            yield (
                directory,
                files,
                validate_qualification(files, "", candidate, key, runtime),
            )


def distribution_sboms(
    first: Path, candidate: dict, qualifications: list[dict]
) -> tuple[dict, dict]:
    sbom = make_sbom(first, candidate, qualifications)
    binding = candidate["source_binding"]
    spdx = legacy.make_spdx(
        sbom, binding["commit"], binding["source_date_epoch"], PROFILE
    )
    spdx["creationInfo"]["creators"] = ["Tool: cigar-context-sdk-distribution"]
    return sbom, spdx


def prov_cell(
    directory: Path | None, files: dict[str, bytes], reader, recorded=None
) -> dict:
    """Check the executed authority cases and independently parse each SDK's output."""
    changes = (
        "revocation",
        "forgotten",
        "metadata",
        "foreign_ticket",
        "domain",
        "final_revocation",
    )
    required_python = {
        "test_shared_golden_json_and_turtle",
        "test_export_never_reads_or_hashes_unselected_lineage",
        *(
            f"test_native_ticket_authority_and_currentness[{change}]"
            for change in changes
        ),
    }
    required_node = {
        "paired golden JSON and Turtle preserve exact IDs, declarations and u64 revision",
        "restricted export never reads host provenance or hidden sources",
        *(f"actual native authority is rechecked after {change}" for change in changes),
    }
    evidence = {}
    for kind in ("wheel", "sdist", "npm"):
        if kind == "npm":
            tap = files["logs/npm-installed-tests.stdout"].decode("utf-8")
            passed = re.findall(
                r"^ok [0-9]+ - (.+)$", tap.replace("\r\n", "\n"), re.MULTILINE
            )
            required = required_node
        else:
            junit = files[f"logs/{kind}-tests.xml"].decode("utf-8")
            require(
                "<!DOCTYPE" not in junit and "\x00" not in junit,
                "invalid installed JUnit",
            )
            root = ET.fromstring(junit)
            passed = [
                case.get("name")
                for case in root.iter("testcase")
                if case.get("classname") == "tests.test_prov"
                and all(
                    case.find(tag) is None for tag in ("skipped", "failure", "error")
                )
            ]
            required = required_python
        require(
            all(passed.count(name) == 1 for name in required),
            f"{kind} PROV authority or mapping case missing",
        )
        path = f"logs/{kind}-prov.json"
        golden = ROOT / "sdk/fixtures/prov-v1-expected.json"
        if recorded is None:
            result = reader((directory / path).absolute(), golden)
        else:
            result = recorded[kind]["reader"]
        require(
            result["passed"] is True
            and result["actual_sha256"] == hashlib.sha256(files[path]).hexdigest(),
            f"{kind} PROV reader input changed",
        )
        features.verify_parser_receipt(files[path], golden.read_bytes(), result)
        evidence[kind] = {"tests": sorted(required), "reader": result}
    return evidence


def measured_tokens(oracle: list[dict]) -> dict:
    values = [
        row["snapshot"]["stats"]["rendered_tokens"]
        for row in oracle
        if "snapshot" in row
    ]
    require(
        bool(values) and all(type(value) is int and value >= 0 for value in values),
        "invalid measured token count",
    )
    return {"minimum": min(values), "maximum": max(values)}


def package_documents(comparison, candidate, records, run_id, sboms, recorded=None):
    """Recreate the entire package review from authenticated raw inputs."""
    require(
        re.fullmatch(r"[0-9]+", run_id or "") is not None,
        "review evidence requires a hosted run ID",
    )
    source = {
        key: comparison[key]
        for key in ("source_commit", "tree", "source_archive", "contract")
    }
    for path in (
        PROFILE.notes,
        "tools/installed_prov_reader.py",
        "sdk/fixtures/prov-v1-expected.json",
    ):
        require(
            distribution.file_record(ROOT / path)["sha256"]
            == candidate["source_binding"]["files"][path],
            "review inputs differ from the candidate",
        )
    reader = None
    if recorded is None:
        reader = runpy.run_path(str(ROOT / "tools/installed_prov_reader.py"))[
            "evaluate"
        ]
    else:
        require(len(recorded) == 14, "incomplete independent parser matrix")
    reports, cells, prov_cells = [], [], []
    for index, (directory, files, report) in enumerate(records):
        platform, runtime = report["platform"], report["runtime"]
        name = f"context-installed-{platform}-{runtime}"
        reports.append(report)
        prov_cells.append(
            {
                "platform": platform,
                "runtime": runtime,
                "versions": report["versions"],
                "artifacts": report["platform_artifacts"],
                "files": report["prov_files"],
                "consumers": prov_cell(
                    directory,
                    files,
                    reader,
                    None if recorded is None else recorded[index]["consumers"],
                ),
            }
        )
        receipt = files["qualification.json"]
        cells.append(
            {
                "platform": platform,
                "runtime": runtime,
                "versions": report["versions"],
                "artifacts": report["platform_artifacts"],
                "receipt": {
                    "artifact": name,
                    "bytes": len(receipt),
                    "sha256": hashlib.sha256(receipt).hexdigest(),
                },
                "reference_apps": report["reference_apps"],
                "offline_comparisons": report["comparisons"],
                "successful_snapshots": report["rust_successes"],
                "expected_refusals": report["expected_errors"],
                "observed_rendered_tokens": measured_tokens(
                    raw_json(files, "offline/rust-oracle.json")
                ),
            }
        )
    sbom, spdx = sboms(reports)
    documents = {
        "comparison.json": comparison,
        "sbom.cdx.json": sbom,
        "sbom.spdx.json": spdx,
        "prov.json": {
            "schema": "cigar.installed-prov-matrix.v1",
            "source": source,
            "cells": prov_cells,
            "status": "passed",
        },
    }
    lines = [
        "## Measurements from the frozen packages",
        "",
        f"Commit `{comparison['source_commit']}`. The ranges below cover successful snapshots in the retained 172-case fixture suite. Each cell compared the wheel, source install and Node package with the native oracle.",
        "",
        "| Target | Runtime | Successful snapshots | Expected refusals | Minimum rendered tokens | Maximum rendered tokens |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for cell in cells:
        tokens = cell["observed_rendered_tokens"]
        lines.append(
            f"| {cell['platform']} | {cell['runtime']} | {cell['successful_snapshots']} | {cell['expected_refusals']} | {tokens['minimum']} | {tokens['maximum']} |"
        )
    notes = (
        (ROOT / PROFILE.notes).read_bytes().rstrip()
        + b"\n\n"
        + ("\n".join(lines) + "\n").encode()
    )
    installed = features.installed_result(
        comparison,
        cells,
        prov_cells,
        context_platforms.platforms(),
        RUNTIMES,
        REFERENCE_JOURNEYS,
    )
    documents["feature-assessment.json"] = features.assessment(comparison, installed)
    documents["matrix.json"] = {
        "schema": "cigar.context-package-matrix.v1",
        "release": distribution.VERSION,
        "release_qualified": False,
        "ci_run": f"https://github.com/{legacy.REPO}/actions/runs/{run_id}",
        "source": source,
        "cells": cells,
        "files_sha256": {
            **{
                name: hashlib.sha256(canonical_json_bytes(doc)).hexdigest()
                for name, doc in documents.items()
            },
            "RELEASE_NOTES.md": hashlib.sha256(notes).hexdigest(),
        },
    }
    return {
        **{name: canonical_json_bytes(doc) for name, doc in documents.items()},
        "RELEASE_NOTES.md": notes,
    }, installed


def package_evidence(args) -> None:
    """Execute the independent parsers, replay every installed cell and retain the review."""
    comparison = distribution.compare_candidates(args.first, args.second, args.commit)
    candidate = load_json(args.first / "candidate.json")
    documents, _ = package_documents(
        comparison,
        candidate,
        installed_evidence(args.qualifications, candidate),
        args.run_id,
        lambda reports: distribution_sboms(args.first, candidate, reports),
    )
    args.directory.mkdir(parents=True, exist_ok=False)
    for name, body in documents.items():
        (args.directory / name).write_bytes(body)


def check_package_documents(documents, comparison, candidate, records, run_id, sboms):
    proof = raw_json(documents, "prov.json")
    expected, installed = package_documents(
        comparison, candidate, records, run_id, sboms, proof["cells"]
    )
    require(documents.keys() == expected.keys(), "package evidence inventory differs")
    for name, body in expected.items():
        require(
            documents[name] == body, f"package evidence differs from raw replay: {name}"
        )
    return installed


def package_review_inputs(directory: Path):
    names = {
        "prov.json",
        "comparison.json",
        "matrix.json",
        "feature-assessment.json",
        "sbom.cdx.json",
        "sbom.spdx.json",
        "RELEASE_NOTES.md",
    }
    require(
        directory.is_dir()
        and not directory.is_symlink()
        and {p.name for p in directory.iterdir()} == names,
        "missing or unexpected verified package evidence",
    )
    return {
        name: features.raw.read_bound(
            features.raw.secure(directory, name), 16 * 1024**2, True
        )
        for name in names
    }


def assemble(args) -> None:
    review = {}
    scope = None
    if distribution.VERSION == "0.15.0":
        if getattr(args, "qualifications", None) is None:
            require_feature_release_qualification()
        review = package_review_inputs(
            args.qualifications / "context-verified-package-evidence"
        )
    require(
        re.fullmatch(r"[0-9a-f]{40}", args.commit) is not None
        and re.fullmatch(r"[0-9]+", args.run_id or "") is not None,
        "assembly requires an exact commit and hosted run ID",
    )
    comparison = distribution.compare_candidates(args.first, args.second, args.commit)
    candidate = load_json(args.first / "candidate.json")
    if distribution.VERSION == "0.15.0":
        installed = check_package_documents(
            review,
            comparison,
            candidate,
            installed_evidence(args.qualifications, candidate),
            args.run_id,
            lambda reports: distribution_sboms(args.first, candidate, reports),
        )
        decision = distribution_decision(
            comparison, installed, args.feature_evidence, args.registration_sha256
        )
        scope = decision.get("qualification_scope")
        review["release-assessment.json"] = canonical_json_bytes(decision)
    # Preserve the older public SDK compatibility suite, then bind its SDK code
    # to the exact code packaged here (native workers have their own full matrix).
    old = legacy.validate_build(args.legacy, args.commit, legacy.STABLE)
    old_npm = distribution.archive_files(
        args.legacy / f"artifacts/hol-org-cigar-{distribution.VERSION}.tgz"
    )
    new_npm = distribution.archive_files(
        args.first / f"artifacts/hol-org-cigar-{distribution.VERSION}.tgz"
    )
    require(
        {
            name: value
            for name, value in old_npm.items()
            if not name.startswith("package/native/")
        }
        == {
            name: value
            for name, value in new_npm.items()
            if not name.startswith("package/native/")
        },
        "legacy compatibility tested different SDK code",
    )
    retained = {
        **{"features/" + name: body for name, body in review.items()},
        "first/candidate.json": (args.first / "candidate.json").read_bytes(),
        "second/candidate.json": (args.second / "candidate.json").read_bytes(),
        "comparison.json": canonical_json_bytes(comparison),
        "legacy/release.json": canonical_json_bytes(old),
    }
    for builder, directory in (("first", args.first), ("second", args.second)):
        for path in sorted((directory / "logs").iterdir()):
            retained[f"{builder}/logs/{path.name}"] = path.read_bytes()
        check_python_coverage.validate(
            raw_json(retained, f"{builder}/logs/python-coverage.json")
        )
        for key in candidate["platforms"]:
            worker = directory / "workers" / key
            for relative in (
                "build.json",
                "checks.json",
                f"native/{key}/manifest.json",
                f"native/{key}/source-closure.json",
                f"native/{key}/dependencies.json",
                f"native/{key}/THIRD_PARTY_NOTICES.txt",
            ):
                retained[f"{builder}/workers/{key}/{relative}"] = (
                    worker / relative
                ).read_bytes()
            for path in sorted((worker / "logs").iterdir()):
                retained[f"{builder}/workers/{key}/logs/{path.name}"] = (
                    path.read_bytes()
                )
    qualifications = []
    for _, files, report in installed_evidence(args.qualifications, candidate):
        prefix = f"installed/{report['platform']}/{report['runtime']}/"
        retained.update({prefix + name: data for name, data in files.items()})
        qualifications.append(report)
    sbom, spdx = distribution_sboms(args.first, candidate, qualifications)
    retained["advisories.json"] = canonical_json_bytes(advisories(sbom))
    output = args.directory.absolute()
    output.mkdir(parents=True, exist_ok=False)
    for name in distribution.artifact_names(set(candidate["platforms"])):
        shutil.copyfile(args.first / "artifacts" / name, output / name)
    with (output / "qualification-evidence.tar.gz").open("xb") as stream:
        with gzip.GzipFile(
            fileobj=stream, mode="wb", filename="", mtime=0
        ) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as archive:
                for name, content in sorted(retained.items()):
                    item = tarfile.TarInfo(name)
                    item.size, item.mode, item.mtime = len(content), 0o644, 0
                    archive.addfile(item, io.BytesIO(content))
    (output / "sbom.cdx.json").write_bytes(canonical_json_bytes(sbom))
    (output / "sbom.spdx.json").write_bytes(canonical_json_bytes(spdx))
    if review:
        (output / "RELEASE_NOTES.md").write_bytes(review["RELEASE_NOTES.md"])
    else:
        shutil.copyfile(ROOT / PROFILE.notes, output / "RELEASE_NOTES.md")
    document = {
        "schema": PROFILE.schema,
        "release": PROFILE.version,
        "source_commit": args.commit,
        "source_binding": candidate["source_binding"],
        "qualification_run": f"https://github.com/{legacy.REPO}/actions/runs/{args.run_id}",
        "independent_builds": 2,
        "platforms": candidate["platforms"],
        "runtime_pairs": RUNTIMES,
        "installed_qualifications": len(qualifications),
        "offline_result_comparisons": sum(row["comparisons"] for row in qualifications),
        "payloads": legacy.inventory(output, PROFILE.payloads),
        "limitations": [
            "Fixture reviewers test the answer-review contract, not real-model factuality.",
            "The portable source install requires an explicit trusted matching worker.",
            "Windows firewall evidence covers external outbound traffic; Windows loopback denial is not claimed.",
        ],
    }
    if scope is not None:
        document["qualification_scope"] = scope
    (output / PROFILE.manifest).write_bytes(canonical_json_bytes(document))
    (output / "SHA256SUMS").write_text(
        "".join(
            f"{row['sha256']}  {row['file']}\n"
            for row in legacy.inventory(output, PROFILE.payloads | {PROFILE.manifest})
        )
    )
    verify(
        output,
        args.commit,
        False,
        feature_evidence=args.feature_evidence,
        registration_sha256=args.registration_sha256,
    )
    print(
        json.dumps(
            {
                "status": "assembled; signed distribution verification pending",
                "platforms": document["platforms"],
                "installed_qualifications": len(qualifications),
            }
        )
    )


def verify(
    directory: Path,
    commit: str,
    attestations: bool,
    manifest_sha256: str | None = None,
    *,
    feature_evidence: Path | None = None,
    registration_sha256: str | None = None,
) -> dict:
    require(
        (feature_evidence is None) == (registration_sha256 is None),
        "feature evidence and registration digest must be supplied together",
    )
    if distribution.VERSION == "0.15.0" and feature_evidence is None:
        # Old manifests lack the scoped decision. Do not infer it from a version.
        manifest = directory / PROFILE.manifest
        require(
            manifest.is_file()
            and not manifest.is_symlink()
            and canonical_json_bytes(load_json(manifest).get("qualification_scope"))
            == canonical_json_bytes(features.sdk_015_scope()),
            "0.15.0 requires its explicit SDK scope. The legacy installed compatibility matrix cannot qualify this scope.",
        )
    document = legacy.verify(directory, commit, attestations, manifest_sha256, PROFILE)
    require(
        document["platforms"] == sorted(context_platforms.platforms())
        and document["runtime_pairs"] == RUNTIMES
        and document["independent_builds"] == 2
        and document["installed_qualifications"] == 14
        and document["offline_result_comparisons"] == 14 * 516,
        "release qualification matrix is incomplete",
    )
    retained = distribution.archive_files(directory / "qualification-evidence.tar.gz")
    first, second = (
        raw_json(retained, "first/candidate.json"),
        raw_json(retained, "second/candidate.json"),
    )
    require(
        first["source_binding"]
        == second["source_binding"]
        == document["source_binding"]
        and first["source_binding"]["commit"] == commit
        and first["source_binding"]["clean"] is True,
        "retained source bindings differ",
    )
    for builder in ("first", "second"):
        check_python_coverage.validate(
            raw_json(retained, f"{builder}/logs/python-coverage.json")
        )
    context_sdk_inputs.verify_committed_source(ROOT, first["source_binding"], commit)
    require(
        raw_json(retained, "comparison.json")
        == distribution.compare_verified_builds(first, second, commit),
        "retained CHECK-002 comparison differs from the two builders",
    )
    require(
        first["diagnostic"] is False
        and second["diagnostic"] is False
        and first["builder"] == "first"
        and second["builder"] == "second",
        "retained builds are diagnostic or not distinct",
    )
    require(
        first["artifacts"]
        == second["artifacts"]
        == {
            name: distribution.file_record(directory / name)
            for name in distribution.artifact_names(set(first["platforms"]))
        },
        "released archives differ from independent builds",
    )
    with tempfile.TemporaryDirectory(prefix="cigar-public-archive-check-") as temporary:
        archives = Path(temporary)
        for name in distribution.artifact_names(set(first["platforms"])):
            shutil.copyfile(directory / name, archives / name)
        distribution.verify_packages(archives, first["workers"])
    qualifications = []
    for key in document["platforms"]:
        require(
            first["workers"][key]["worker"] == second["workers"][key]["worker"],
            "retained native bytes differ",
        )
        for runtime in RUNTIMES:
            qualifications.append(
                validate_qualification(
                    retained, f"installed/{key}/{runtime}/", first, key, runtime
                )
            )
    rebuilt = make_sbom(
        directory,
        first,
        qualifications,
        archives=directory,
        inventories={
            key: raw_json(
                retained, f"first/workers/{key}/native/{key}/dependencies.json"
            )
            for key in first["platforms"]
        },
    )
    require(
        rebuilt == load_json(directory / "sbom.cdx.json"),
        "SBOM differs from shipped archives and installed dependency evidence",
    )
    spdx = legacy.make_spdx(
        rebuilt, commit, first["source_binding"]["source_date_epoch"], PROFILE
    )
    spdx["creationInfo"]["creators"] = ["Tool: cigar-context-sdk-distribution"]
    require(
        spdx == load_json(directory / "sbom.spdx.json"),
        "SPDX dependency evidence differs",
    )
    if distribution.VERSION == "0.15.0":
        review = {
            name.removeprefix("features/"): body
            for name, body in retained.items()
            if name.startswith("features/")
        }
        recorded = review.pop("release-assessment.json", None)
        require(recorded is not None, "missing retained feature decision")
        comparison = distribution.compare_verified_builds(first, second, commit)

        def records():
            for report in qualifications:
                prefix = f"installed/{report['platform']}/{report['runtime']}/"
                yield (
                    None,
                    {
                        k.removeprefix(prefix): v
                        for k, v in retained.items()
                        if k.startswith(prefix)
                    },
                    report,
                )

        run_id = document["qualification_run"].rsplit("/", 1)[-1]
        require(
            document["qualification_run"]
            == f"https://github.com/{legacy.REPO}/actions/runs/{run_id}",
            "wrong qualification workflow",
        )
        installed = check_package_documents(
            review, comparison, first, records(), run_id, lambda _: (rebuilt, spdx)
        )
        decision = distribution_decision(
            comparison, installed, feature_evidence, registration_sha256
        )
        check_release_decision(
            document,
            recorded,
            decision,
            (directory / "RELEASE_NOTES.md").read_bytes(),
            review["RELEASE_NOTES.md"],
        )
    advisory = raw_json(retained, "advisories.json")
    require(
        not advisory["findings"]
        and all(not row.get("vulns") for row in advisory["response"]["results"]),
        "retained dependency advisories need review",
    )
    return document


def main() -> None:
    require(not sys.flags.optimize, "release qualification requires assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("package-evidence", "assemble", "verify"))
    parser.add_argument("--first", type=Path)
    parser.add_argument("--second", type=Path)
    parser.add_argument("--qualifications", type=Path)
    parser.add_argument("--legacy", type=Path)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id")
    parser.add_argument("--verify-attestations", action="store_true")
    parser.add_argument(
        "--check-advisories",
        action="store_true",
        help="Repeat the public dependency advisory lookup before publication",
    )
    parser.add_argument("--manifest-sha256")
    parser.add_argument(
        "--feature-evidence",
        type=Path,
        help="Root of externally registered raw studies",
    )
    parser.add_argument(
        "--registration-sha256", help="Independent pin for registration.json"
    )
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args()
    reject_evidence_directory(args.evidence_dir, "stable distribution release")
    require(
        (args.feature_evidence is None) == (args.registration_sha256 is None),
        "supply both --feature-evidence and --registration-sha256",
    )
    require(
        args.command == "verify" or not args.verify_attestations,
        "attestation verification requires the verify command and signed payloads",
    )
    if args.command == "package-evidence":
        require(
            args.feature_evidence is None,
            "package review cannot approve external feature studies",
        )
        require(
            all(
                value is not None
                for value in (args.first, args.second, args.qualifications)
            )
            and re.fullmatch(r"[0-9a-f]{40}", args.commit) is not None
            and re.fullmatch(r"[0-9]+", args.run_id or "") is not None,
            "package evidence requires two builds, installed receipts, an exact commit and hosted run ID",
        )
        package_evidence(args)
    elif args.command == "assemble":
        require(
            all(
                getattr(args, key) is not None
                for key in ("first", "second", "qualifications", "legacy", "run_id")
            ),
            "assembly requires complete native, SDK and installed evidence",
        )
        assemble(args)
    else:
        result = verify(
            args.directory,
            args.commit,
            args.verify_attestations,
            args.manifest_sha256,
            feature_evidence=args.feature_evidence,
            registration_sha256=args.registration_sha256,
        )
        if args.check_advisories:
            advisories(load_json(args.directory / "sbom.cdx.json"))
        print(
            json.dumps(
                {
                    "status": "verified",
                    "release": result["release"],
                    "signed": args.verify_attestations,
                    "qualification_scope": result.get("qualification_scope"),
                    "pending_required_checks": (
                        [features.FINAL_ARTIFACT]
                        if not args.verify_attestations
                        and distribution.VERSION == "0.15.0"
                        else []
                    ),
                }
            )
        )


if __name__ == "__main__":
    try:
        main()
    except (
        ReleaseError,
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        raise SystemExit(f"release verification failed: {error}") from error
