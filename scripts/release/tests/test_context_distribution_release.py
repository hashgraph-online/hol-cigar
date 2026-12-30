from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import context_distribution as distribution  # noqa: E402
import context_distribution_release as release  # noqa: E402
import context_registry_readback as registry  # noqa: E402
from context_sdk_cases import build_cases  # noqa: E402
from release_lib import ReleaseError, canonical_json_bytes  # noqa: E402


class FeatureReleaseBoundaryTests(unittest.TestCase):
    def test_015_assembly_refuses_before_old_matrix_network_or_output(self):
        with (
            mock.patch.object(distribution, "VERSION", "0.15.0"),
            mock.patch.object(distribution, "compare_candidates") as compared,
            mock.patch.object(release, "advisories") as queried,
            mock.patch.object(Path, "mkdir") as created,
        ):
            # No candidate or output access before the required package inputs exist.
            with self.assertRaisesRegex(
                ReleaseError, "feature qualification is unavailable"
            ):
                release.assemble(SimpleNamespace())
            compared.assert_not_called()
            queried.assert_not_called()
            created.assert_not_called()

    def test_015_verification_cannot_trust_a_legacy_passed_manifest(self):
        with (
            mock.patch.object(distribution, "VERSION", "0.15.0"),
            mock.patch.object(
                release.legacy, "verify", return_value={"release": "0.15.0"}
            ) as verified,
        ):
            with self.assertRaisesRegex(
                ReleaseError, "legacy installed compatibility matrix"
            ):
                release.verify(Path("unused-fixture"), "1" * 40, True, "2" * 64)
            verified.assert_not_called()

    def test_014_profile_has_no_015_feature_gate(self):
        with mock.patch.object(distribution, "VERSION", "0.14.0"):
            release.require_feature_release_qualification()


class ReleaseAssessmentTests(unittest.TestCase):
    """Synthetic reducer inputs exercise joins and refusals, never release approval."""

    def setUp(self):
        self.comparison = {
            "status": "identical",
            "independent_builds": 2,
            "artifacts": {f"archive-{i}": {} for i in range(11)},
            "source_commit": "1" * 40,
            "tree": "2" * 40,
            "candidate_receipts_sha256": {"first": "a" * 64, "second": "b" * 64},
            "platform_artifacts": {
                name: {"worker": name} for name in release.context_platforms.platforms()
            },
        }
        self.cells = []
        self.prov = []
        for name, artifacts in self.comparison["platform_artifacts"].items():
            for runtime, versions in release.RUNTIMES.items():
                shared = dict(
                    platform=name,
                    artifacts=artifacts,
                    runtime=runtime,
                    versions=versions,
                )
                self.cells.append(
                    dict(
                        **shared,
                        offline_comparisons=516,
                        reference_apps=dict.fromkeys(release.REFERENCE_JOURNEYS),
                    )
                )
                self.prov.append(
                    dict(**shared, consumers=dict.fromkeys(("npm", "wheel", "sdist")))
                )

    def installed(self):
        return release.features.installed_result(
            self.comparison,
            self.cells,
            self.prov,
            release.context_platforms.platforms(),
            release.RUNTIMES,
            release.REFERENCE_JOURNEYS,
        )

    def test_package_replay_closes_only_installed_dimensions(self):
        installed = self.installed()
        result = release.features.assessment(self.comparison, installed)
        self.assertFalse(result["release_qualified"])
        self.assertEqual(
            set(result["completed_checks"]), set(release.features.INSTALLED_CHECKS)
        )
        self.assertEqual(
            set(result["pending_required_checks"]),
            set(release.features.raw.PENDING) - set(release.features.INSTALLED_CHECKS),
        )
        self.assertEqual(installed["reference_runs"], 84)
        self.assertEqual(installed["prov_consumers"], 42)
        with (
            mock.patch("builtins.print"),
            self.assertRaisesRegex(ReleaseError, "Missing raw study registration"),
        ):
            release.require_feature_release_qualification(self.comparison, installed)

    def test_incomplete_or_duplicated_installations_fail(self):
        self.cells.pop()
        with self.assertRaisesRegex(ReleaseError, "duplicate installed"):
            self.installed()
        self.cells.append(self.cells[0])
        with self.assertRaisesRegex(ReleaseError, "duplicate installed"):
            self.installed()

    def sdk_decision(self):
        with mock.patch("builtins.print"):
            return release.distribution_decision(
                self.comparison, self.installed(), None, None
            )

    def test_sdk_scope_preserves_full_assessment_and_exact_deferrals(self):
        measured = release.features.assessment(self.comparison, self.installed())
        decision = self.sdk_decision()
        scope = decision.pop("qualification_scope")
        self.assertEqual(decision, measured)
        self.assertFalse(decision["release_qualified"])
        self.assertFalse(scope["full_feature_qualification"])
        self.assertTrue(scope["signed_verification_required"])
        self.assertEqual(scope["version"], "0.15.0")
        self.assertEqual(scope["verified_feature_checks"], measured["completed_checks"])
        self.assertEqual(len(scope["deferred_feature_checks"]), 12)
        self.assertCountEqual(
            scope["deferred_feature_checks"], measured["assembly_blockers"]
        )
        self.assertNotIn(
            release.features.FINAL_ARTIFACT, scope["deferred_feature_checks"]
        )
        self.assertTrue(
            set(scope["deferred_feature_checks"]).isdisjoint(
                scope["verified_feature_checks"]
            )
        )

    def test_sdk_scope_never_defers_new_requirements_or_incomplete_installs(self):
        raw = release.features.raw
        with mock.patch.object(
            raw, "PENDING", raw.PENDING + ("future-required-check",)
        ):
            with self.assertRaisesRegex(ReleaseError, "documented deferrals"):
                self.sdk_decision()
        with self.assertRaisesRegex(ReleaseError, "installed checks"):
            release.distribution_decision(self.comparison, None, None, None)
        with self.assertRaisesRegex(ReleaseError, "incomplete package"):
            release.distribution_decision(
                self.comparison, {**self.installed(), "reference_runs": 83}, None, None
            )
        for key, value in (
            ("independent_builds", 1),
            ("status", "different"),
            ("artifacts", {}),
        ):
            with (
                self.subTest(key=key),
                self.assertRaisesRegex(ReleaseError, "SDK scope"),
            ):
                release.distribution_decision(
                    {**self.comparison, key: value}, self.installed(), None, None
                )

    def test_sdk_scope_not_inherited_by_other_versions(self):
        with (
            mock.patch.object(distribution, "VERSION", "0.14.2"),
            mock.patch.object(release.features, "assess_sdk_015") as applied,
        ):
            self.assertIsNone(self.sdk_decision())
            applied.assert_not_called()

    def test_bad_or_partial_raw_evidence_never_falls_back_to_sdk_scope(self):
        for location, pin in ((None, "a" * 64), (Path("missing"), None)):
            with self.assertRaisesRegex(ReleaseError, "supplied together"):
                release.distribution_decision(
                    self.comparison, self.installed(), location, pin
                )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "registration.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "FeatureRegistrationBinding"):
                release.distribution_decision(
                    self.comparison, self.installed(), root, "a" * 64
                )
        failed = [
            {
                "id": "bad",
                "kind": "retrieval",
                "platform": "linux",
                "raw_cell": "retrieval",
                "reducer_result": {
                    "purpose": "held-out",
                    "numerical_gates_passed": False,
                },
            }
        ]
        with (
            mock.patch.object(
                release.features, "registered_studies", return_value=failed
            ),
            mock.patch("builtins.print"),
        ):
            with self.assertRaisesRegex(ReleaseError, "Failed numerical studies: bad"):
                release.distribution_decision(
                    self.comparison, self.installed(), Path("test"), "a" * 64
                )

    def test_scoped_readback_rejects_altered_scope_notes_or_attestation_claims(self):
        result = self.sdk_decision()
        scoped = {"qualification_scope": result["qualification_scope"]}
        recorded = canonical_json_bytes(result)
        notes = b"Scope and measured token ranges"
        release.check_release_decision(scoped, recorded, result, notes, notes)
        for field, value in (
            ("deferred_feature_checks", []),
            ("signed_verification_required", False),
            ("full_feature_qualification", True),
            ("version", "0.15.1"),
            ("full_feature_qualification", 0),
        ):
            edited = copy.deepcopy(scoped)
            edited["qualification_scope"][field] = value
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ReleaseError, "release scope"),
            ):
                release.check_release_decision(edited, recorded, result, notes, notes)
        with self.assertRaisesRegex(ReleaseError, "published notes"):
            release.check_release_decision(
                scoped, recorded, result, b"unlimited", notes
            )
        with self.assertRaisesRegex(ReleaseError, "retained feature"):
            release.check_release_decision(
                scoped,
                canonical_json_bytes({**result, "release_qualified": True}),
                result,
                notes,
                notes,
            )

    def test_manifest_scope_does_not_replace_archive_or_signature_verification(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                release.legacy,
                "verify",
                side_effect=ReleaseError("archive verification"),
            ) as verify,
        ):
            path = Path(tmp)
            manifest = path / release.PROFILE.manifest
            manifest.write_bytes(b'{"release":"0.15.0"}')
            with self.assertRaisesRegex(ReleaseError, "explicit SDK scope"):
                release.verify(path, "1" * 40, True, "a" * 64)
            verify.assert_not_called()
            manifest.write_bytes(
                canonical_json_bytes(
                    {"qualification_scope": release.features.sdk_015_scope()}
                )
            )
            with self.assertRaisesRegex(ReleaseError, "archive verification"):
                release.verify(path, "1" * 40, True, "a" * 64)
            verify.assert_called_once_with(
                path, "1" * 40, True, "a" * 64, release.PROFILE
            )

    def test_only_signature_and_distribution_follow_assembly(self):
        features = release.features
        checks = [k for k in features.raw.PENDING if k != features.FINAL_ARTIFACT]
        result = features.assembly_requirements(checks, {"study": True}, True)
        self.assertEqual(result["pending_required_checks"], [features.FINAL_ARTIFACT])
        self.assertTrue(result["feature_checks_for_assembly_passed"])
        self.assertFalse(result["release_qualified"])
        with self.assertRaisesRegex(ReleaseError, "premature"):
            features.assembly_requirements(
                [*checks, features.FINAL_ARTIFACT], {"study": True}, True
            )
        for check in checks:
            remaining = [other for other in checks if other != check]
            result = features.assembly_requirements(remaining, {"study": True}, True)
            self.assertEqual(result["assembly_blockers"], [check])
            self.assertFalse(result["feature_checks_for_assembly_passed"])
        for studies, observed in (
            ({"study": False}, True),
            ({}, True),
            ({"study": True}, False),
        ):
            self.assertFalse(
                features.assembly_requirements(checks, studies, observed)[
                    "feature_checks_for_assembly_passed"
                ]
            )

    def test_substituted_archive_or_provenance_fails(self):
        self.prov[0]["artifacts"] = {"worker": "different"}
        with self.assertRaisesRegex(ReleaseError, "matrix drift"):
            self.installed()
        self.cells[0]["artifacts"] = self.prov[0]["artifacts"]
        with self.assertRaisesRegex(ReleaseError, "matrix drift"):
            self.installed()

    def test_missing_negative_app_or_parser_consumer_fails(self):
        apps = self.cells[0]["reference_apps"]
        key, _ = apps.popitem()
        with self.assertRaisesRegex(ReleaseError, "matrix drift"):
            self.installed()
        apps[key] = None
        self.prov[0]["consumers"].pop("sdist")
        with self.assertRaisesRegex(ReleaseError, "matrix drift"):
            self.installed()

    def test_rehashed_prov_output_still_has_to_match_golden(self):
        golden = (release.ROOT / "sdk/fixtures/prov-v1-expected.json").read_bytes()
        corpus = json.loads(golden)
        corpus["host_subset"] = corpus["host_full"]
        replaced = canonical_json_bytes(corpus)
        with self.assertRaisesRegex(ReleaseError, "PROV serialization"):
            release.features.verify_parser_receipt(
                replaced,
                golden,
                {"passed": True, "actual_sha256": hashlib.sha256(replaced).hexdigest()},
            )
        with self.assertRaisesRegex(ReleaseError, "reader output"):
            release.features.verify_parser_receipt(golden, golden, {"passed": True})

    def test_changed_package_documents_never_authorize_promotion(self):
        documents = {
            "prov.json": b'{"cells":[]}',
            "feature-assessment.json": b'{"release_qualified":true}',
        }
        expected = {
            **documents,
            "feature-assessment.json": b'{"release_qualified":false}',
        }
        with (
            mock.patch.object(
                release, "package_documents", return_value=(expected, self.installed())
            ),
            self.assertRaisesRegex(ReleaseError, "feature-assessment.json"),
        ):
            release.check_package_documents(
                documents, self.comparison, {}, [], "1", None
            )

    @staticmethod
    def run_parts(platform, study):
        duration, restarts, _ = release.features.SCHEDULE[study]
        values = {
            "maintenance": {"restart": restarts},
            "elapsed_seconds": duration,
            "maximum_unexplained_gap_seconds": 1,
            "observation_records": 100,
        }
        primary = hashlib.sha256((platform + study).encode()).hexdigest()
        projected = hashlib.sha256(primary.encode()).hexdigest()
        return {
            "broker": dict(**values, observations_sha256=primary),
            "memory": dict(
                **values,
                platform=platform,
                study=study,
                purpose="acceptance",
                worker_replacements=restarts,
                memory_and_cadence_qualified=True,
                persistent_processes_plateau_passed=True,
                peak_aggregate_rss_bytes=100,
                observations_sha256=projected,
            ),
            "clock": {
                "inputs_sha256": {
                    "observations.jsonl": primary,
                    "process-observations.jsonl": projected,
                },
                "primary_records": 100,
                "projected_process_records": 100,
                "clock_consistency_passed": True,
                "wall_clock_reversed": False,
            },
        }

    def test_recovery_requires_the_real_schedule_and_memory_bounds(self):
        platform = release.features.REQUIRED_HOSTS[0]
        for name, value in [
            ("purpose", "diagnostic"),
            ("worker_replacements", 22),
            ("peak_aggregate_rss_bytes", 2**31),
            ("persistent_processes_plateau_passed", False),
            ("maximum_unexplained_gap_seconds", 6),
            ("elapsed_seconds", 86399),
        ]:
            parts = self.run_parts(platform, "recovery")
            parts["memory"][name] = value
            if name == "elapsed_seconds":
                parts["broker"][name] = value
            with self.subTest(name=name):
                self.assertFalse(
                    release.features.join_endurance(parts, platform, "recovery")
                )

    def test_observations_cannot_be_spliced_between_runs(self):
        platform = release.features.REQUIRED_HOSTS[0]
        parts = self.run_parts(platform, "uninterrupted")
        parts["clock"]["inputs_sha256"]["observations.jsonl"] = "8" * 64
        with self.assertRaisesRegex(ReleaseError, "same run"):
            release.features.join_endurance(parts, platform, "uninterrupted")

    def windows_fixture(self):
        features = release.features
        self.comparison["source_archive"] = {"sha256": "d" * 64}
        parts = self.run_parts(features.WINDOWS, "uninterrupted")
        parts["memory"]["study"] = "windows-mixed"
        parts["broker"]["total_cycles"] = 200
        parts["broker"]["elapsed_seconds"] = parts["memory"]["elapsed_seconds"] = 86400
        installed = {
            "binding": {
                "source_commit": self.comparison["source_commit"],
                "tree": self.comparison["tree"],
                "candidate_sha256": "a" * 64,
                "target": features.WINDOWS,
                "source_archive_sha256": "d" * 64,
            },
            "operations": {
                "total_cycles": 200,
                "maintenance": parts["broker"]["maintenance"],
            },
            "clocks": parts["clock"],
            "memory": parts["memory"],
            "diagnostic": False,
            "windows_checks_passed": True,
            "faults": {
                "windows_matrix": True,
                "disk_full": True,
                "verified_stores": {
                    "sqlite-checkpoint.v1": ["recovered"],
                    "sqlite-rows.v1": ["recovered"],
                },
            },
        }
        return {"installed": installed, "broker": parts["broker"]}

    def test_windows_replay_requires_full_schedule_and_both_ntfs_recoveries(self):
        features = release.features
        fixture = self.windows_fixture()
        row = dict(
            kind="windows",
            id="win",
            platform=features.WINDOWS,
            raw_cell="windows",
            reducer_result=fixture,
        )
        checks, _, numbers = features.study_results([row], self.comparison)
        self.assertEqual(checks, [features.WINDOWS_CHECK])
        self.assertEqual(numbers, {"win": True})
        for key in ("disk_full", "windows_matrix"):
            data = self.windows_fixture()
            data["installed"]["faults"][key] = False
            self.assertFalse(features.windows_result(data, self.comparison))
        for mode in ("sqlite-rows.v1", "sqlite-checkpoint.v1"):
            data = self.windows_fixture()
            data["installed"]["faults"]["verified_stores"][mode] = ["source"]
            self.assertFalse(features.windows_result(data, self.comparison))
        for duration, diagnostic in ((86399, False), (86400, True)):
            data = self.windows_fixture()
            data["installed"]["diagnostic"] = diagnostic
            data["broker"]["elapsed_seconds"] = data["installed"]["memory"][
                "elapsed_seconds"
            ] = duration
            self.assertFalse(features.windows_result(data, self.comparison))

    def test_windows_replay_rejects_spliced_distribution_and_operation_logs(self):
        for name in (
            "source_commit",
            "tree",
            "candidate_sha256",
            "source_archive_sha256",
            "target",
        ):
            data = self.windows_fixture()
            data["installed"]["binding"][name] = "unrelated"
            with self.assertRaisesRegex(ReleaseError, "another distribution"):
                release.features.windows_result(data, self.comparison)
        data = self.windows_fixture()
        data["broker"]["total_cycles"] += 1
        with self.assertRaisesRegex(ReleaseError, "operation replay differs"):
            release.features.windows_result(data, self.comparison)

    def test_telemetry_needs_all_paired_comparisons_and_matching_windows_bytes(self):
        features = release.features
        windows = self.windows_fixture()
        binding = windows["installed"]["binding"]
        binding.update(archives={"node": "e" * 64}, members_sha256={"node": "f" * 64})
        common = dict(
            binding={**binding, "target": features.DARWIN}, plan_sha256="9" * 64
        )
        estimates = [
            dict(
                mode=mode,
                slot=slot,
                operation=operation,
                strictly_below_five_percent=True,
            )
            for mode in ("healthy", "outage")
            for slot in range(12)
            for operation in ("compile", "forget")
        ]
        study = dict(
            **common,
            kind="study",
            cells=[{}] * 24,
            paired_checks_passed=True,
            numerics={"numerical_criteria_satisfied": True, "comparisons": estimates},
        )
        data = {"feasibility": dict(**common, kind="feasibility"), "study": study}
        rows = [
            dict(
                kind=kind,
                platform=platform,
                id=kind,
                raw_cell=kind,
                reducer_result=result,
            )
            for kind, platform, result in (
                ("windows", features.WINDOWS, windows),
                ("telemetry", features.DARWIN, data),
            )
        ]
        self.assertEqual(
            features.study_results(rows, self.comparison)[0],
            [features.WINDOWS_CHECK, features.TELEMETRY_CHECK],
        )
        estimates[-1]["strictly_below_five_percent"] = False
        self.assertFalse(features.telemetry_result(data, self.comparison))
        estimates[-1]["strictly_below_five_percent"] = True
        old = estimates[-1]
        estimates[-1] = estimates[0]
        self.assertFalse(features.telemetry_result(data, self.comparison))
        estimates[-1] = old
        study["binding"]["candidate_sha256"] = "b" * 64
        with self.assertRaisesRegex(ReleaseError, "different candidate"):
            features.study_results(rows, self.comparison)
        study["kind"] = "functional"
        with self.assertRaisesRegex(ReleaseError, "unpaired"):
            features.telemetry_result(data, self.comparison)

    def test_both_hosts_and_all_three_reducers_required(self):
        rows = []
        for platform in release.features.REQUIRED_HOSTS:
            for kind, part in self.run_parts(platform, "uninterrupted").items():
                rows.append(
                    dict(
                        platform=platform,
                        kind=kind,
                        raw_cell="uninterrupted",
                        reducer_result=part,
                    )
                )
        self.assertEqual(release.features.study_results(rows[:-1])[0], [])
        self.assertEqual(
            release.features.study_results(rows)[0],
            ["72h-MacARM-and-Linux-uninterrupted"],
        )
        with self.assertRaisesRegex(ReleaseError, "duplicate endurance"):
            release.features.study_results(rows + rows)

    def test_short_pilot_cannot_substitute_for_held_out_study(self):
        rows = [
            dict(
                kind="retrieval",
                platform="linux",
                raw_cell="retrieval",
                id="pilot",
                reducer_result=dict(
                    purpose="development",
                    numerical_gates_passed=True,
                    safety_violations=[],
                ),
            )
        ]
        self.assertEqual(release.features.study_results(rows)[2], {"pilot": False})


class InstalledEvidenceTests(unittest.TestCase):
    """A passed summary cannot hide failed, absent, or substituted raw results."""

    def setUp(self):
        self.files = {}
        self.candidate = {
            "source_binding": {"commit": "1" * 40},
            "artifacts": {
                name: self.record(name.encode())
                for name in distribution.artifact_names({"darwin-arm64"})
            },
            "workers": {"darwin-arm64": {"worker": {"sha256": "b" * 64}}},
        }
        cases = build_cases(release.ROOT)
        self.put("cases.json", cases)
        self.put("programs.json", ["/fixture/python", "/fixture/node"])
        oracle = [{"error": "RequiredUnavailable"} for _ in cases]
        self.put("offline/rust-oracle.json", oracle)
        policy = {
            "kind": "macos-sandbox-deny-network",
            "provider_calls": 0,
            "probes": [
                {"address": address, "errno": 1, "denied": True}
                for address in ("1.1.1.1", "127.0.0.1")
            ],
        }
        self.put("offline/network-policy.json", policy)
        checks = [f"workflow-fixture-{i}" for i in range(13)]
        shared_views = {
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
        self.report = {
            "schema": "cigar.context-distribution-qualification.v1",
            "status": "passed",
            "diagnostic": False,
            "platform": "darwin-arm64",
            "runtime": "minimum",
            "versions": release.RUNTIMES["minimum"],
            "source_binding": self.candidate["source_binding"],
            "candidate_artifacts": self.candidate["artifacts"],
            "platform_artifacts": distribution.platform_artifacts(
                self.candidate, "darwin-arm64"
            ),
            "cases": 172,
            "comparisons": 516,
            "rust_successes": 0,
            "expected_errors": 172,
            "network_policy": policy,
            "full_workflow_checks": checks,
            "shared_view_workflow": shared_views,
            "legacy_exports": {},
        }
        install = []
        receipts = {}
        for kind in ("wheel", "sdist"):
            for name in ("venv", "install", "tests", "legacy-entrypoint"):
                install.append(self.log("logs/", f"{kind}-{name}", b"passed\n"))
            receipts[kind] = {
                "schema": "cigar.installed-runtime-dependencies.v1",
                "ecosystem": "pypi",
                "name": "hol-cigar",
                "version": distribution.VERSION,
                "requirements": ["protobuf<8,>=6.33.5"],
                "components": [
                    {
                        "name": "protobuf",
                        "version": release.PROTOBUF_VERSIONS["minimum"],
                        "license": "3-Clause BSD License",
                        "metadata_sha256": "2" * 64,
                        "record_sha256": "3" * 64,
                    }
                ],
            }
        receipts["npm"] = {
            "schema": "cigar.installed-runtime-dependencies.v1",
            "ecosystem": "npm",
            "name": "@hol-org/cigar",
            "version": distribution.VERSION,
            "requirements": {"@bufbuild/protobuf": "2.11.0"},
            "components": [
                {
                    "name": "@bufbuild/protobuf",
                    "version": "2.11.0",
                    "license": "(Apache-2.0 AND BSD-3-Clause)",
                    "metadata_sha256": "4" * 64,
                    "integrity": "sha512-fixture",
                }
            ],
        }
        self.report["runtime_dependencies"] = receipts
        for kind, receipt in receipts.items():
            install.append(
                self.log("logs/", f"{kind}-dependencies", canonical_json_bytes(receipt))
            )
        install.extend(
            self.log("logs/", name, b"passed\n")
            for name in (
                "python-inputs-venv",
                "python-inputs-install",
                "npm-test-dependencies-install",
                "npm-install",
                "npm-installed-tests",
            )
        )
        # Use the same public teaching fixtures as the feature replay unit tests.
        from scripts.release.tests import (
            test_context_feature_additional_qualification as app_fixtures,
        )

        fixture = json.loads(
            (release.ROOT / "sdk/fixtures/reference-apps-v1.json").read_bytes()
        )
        app_oracle = SimpleNamespace(
            **runpy.run_path(str(release.ROOT / "benchmarks/reference_app_evidence.py"))
        )
        journals = {}
        app_checks = []
        with mock.patch.object(app_fixtures, "reference", app_oracle):
            for name, (runtime, app) in release.REFERENCE_JOURNEYS.items():
                journals[name] = app_fixtures.application_output(fixture, app, runtime)
                app_checks.append(
                    self.log(
                        "reference-offline/logs/",
                        name,
                        canonical_json_bytes(journals[name]),
                    )
                )
        self.report["reference_apps"] = release.replay_reference_apps(journals)
        offline = []
        for kind in ("wheel", "sdist", "npm"):
            self.report["legacy_exports"][kind] = ["FixtureExport"]
            for name, value, code in (
                (
                    "offline-oracle",
                    {"results": oracle, "exports": ["FixtureExport"]},
                    0,
                ),
                (
                    "doctor",
                    {
                        "status": "ready",
                        "compile_verified": True,
                        "capabilities": {"requires_hol_services": False},
                    },
                    0,
                ),
                (
                    "demo",
                    {
                        "status": "passed",
                        "reviewer": "scripted-fixture",
                        "checks": checks,
                    },
                    0,
                ),
                (
                    "shared-views",
                    shared_views,
                    0,
                ),
                (
                    "missing-worker",
                    {"error_code": "WorkerUnavailable", "compile_verified": False},
                    1,
                ),
            ):
                offline.append(
                    self.log(
                        "offline/logs/",
                        f"{kind}-{name}",
                        canonical_json_bytes(value),
                        code,
                    )
                )
        self.report["installation_checks"] = install
        self.report["offline_checks"] = offline
        for name in release.PROV_FILES:
            self.files.setdefault(name, b"fixture")
        self.report["prov_files"] = {
            name: self.record(self.files[name]) for name in release.PROV_FILES
        }
        prepared = {
            key: self.report[key]
            for key in (
                "source_binding",
                "candidate_artifacts",
                "platform_artifacts",
                "diagnostic",
                "platform",
                "runtime",
                "versions",
                "runtime_dependencies",
                "prov_files",
            )
        }
        prepared.update(
            schema="cigar.context-distribution-install.v1",
            status="installed-tests-passed",
            checks=install,
        )
        prepared.update(
            {
                name: self.record(self.files[f"{name}.json"])
                for name in ("cases", "programs")
            }
        )
        self.put("prepare.json", prepared)
        self.put(
            "reference-offline/reference.json",
            {
                "prepare": self.record(self.files["prepare.json"]),
                "network_policy": {
                    "kind": "macos-sandbox-broker-loopback",
                    "provider_calls": 0,
                    "probes": [policy["probes"][0]],
                },
                "apps": self.report["reference_apps"],
                "checks": app_checks,
            },
        )
        self.put("qualification.json", self.report)

    def put(self, name, value):
        self.files[name] = canonical_json_bytes(value)

    @staticmethod
    def record(content):
        return {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}

    def log(self, prefix, name, content, code=0):
        self.files[f"{prefix}{name}.stdout"] = content
        self.files[f"{prefix}{name}.stderr"] = b""
        return {
            "name": name,
            "exit_code": code,
            "expected_exit": code,
            "stdout": self.record(content),
            "stderr": self.record(b""),
        }

    def verify(self):
        return release.validate_qualification(
            self.files, "", self.candidate, "darwin-arm64", "minimum"
        )

    def test_complete_retained_results_pass(self):
        self.assertEqual(self.verify(), self.report)

    def test_node_test_dependencies_install_is_required_in_both_receipts(self):
        prepared = json.loads(self.files["prepare.json"])
        shortened = [
            step
            for step in prepared["checks"]
            if step["name"] != "npm-test-dependencies-install"
        ]
        prepared["checks"] = self.report["installation_checks"] = shortened
        self.put("prepare.json", prepared)
        self.put("qualification.json", self.report)
        with self.assertRaisesRegex(
            ReleaseError, "required qualification checks missing"
        ):
            self.verify()

    def test_measured_limits_use_only_successful_native_snapshots(self):
        rows = [{"snapshot": {"stats": {"rendered_tokens": n}}} for n in (0, 32, 9)]
        self.assertEqual(
            release.measured_tokens([*rows, {"error": "LimitExceeded"}]),
            {"minimum": 0, "maximum": 32},
        )
        with self.assertRaisesRegex(ReleaseError, "invalid measured token count"):
            release.measured_tokens(
                [{"snapshot": {"stats": {"rendered_tokens": True}}}]
            )

    def test_reference_apps_require_external_network_denial(self):
        reference = json.loads(self.files["reference-offline/reference.json"])
        reference["network_policy"]["probes"][0]["denied"] = False
        self.put("reference-offline/reference.json", reference)
        with self.assertRaisesRegex(ReleaseError, "lack external network denial"):
            self.verify()

    def test_changed_prov_output_is_rejected_before_parser_replay(self):
        self.files["logs/npm-prov.json"] = b"changed"
        with self.assertRaisesRegex(ReleaseError, "retained PROV"):
            release.validate_qualification(
                self.files, "", self.candidate, "darwin-arm64", "minimum"
            )

    def test_missing_prov_authority_cases_are_rejected_before_parsing_the_corpus(self):
        self.files["logs/wheel-tests.xml"] = b"<testsuite/>"
        reader = mock.Mock()
        with self.assertRaisesRegex(ReleaseError, "wheel PROV authority"):
            release.prov_cell(Path("."), self.files, reader)
        reader.assert_not_called()

    def test_rejects_rehashed_reference_journal_with_a_private_grant_still_live(self):
        name = "node-reference-department"
        journal = json.loads(self.files[f"reference-offline/logs/{name}.stdout"])
        journal["result"]["revoked_dispatched"] = True
        content = canonical_json_bytes(journal)
        self.files[f"reference-offline/logs/{name}.stdout"] = content
        reference = json.loads(self.files["reference-offline/reference.json"])
        next(step for step in reference["checks"] if step["name"] == name)["stdout"] = (
            self.record(content)
        )
        self.put("reference-offline/reference.json", reference)
        self.put("qualification.json", self.report)
        with self.assertRaisesRegex(ReleaseError, "reference application oracle"):
            self.verify()

    def test_installed_worker_and_packages_must_match_the_compared_platform(self):
        prepared = json.loads(self.files["prepare.json"])
        for name in self.report["platform_artifacts"]:
            with self.subTest(name=name):
                report = copy.deepcopy(self.report)
                report["platform_artifacts"][name] = "0" * 64
                # Even two mutually consistent installed receipts cannot rebind a payload.
                prepared["platform_artifacts"] = report["platform_artifacts"]
                self.put("prepare.json", prepared)
                self.put("qualification.json", report)
                with self.assertRaisesRegex(
                    ReleaseError, "different source or archives"
                ):
                    self.verify()

    def test_failed_or_omitted_checks_cannot_hide_behind_passed_summary(self):
        for change in ("failed", "omitted", "duplicate"):
            with self.subTest(change=change):
                report = copy.deepcopy(self.report)
                if change == "failed":
                    report["offline_checks"][0]["exit_code"] = 2
                elif change == "omitted":
                    report["offline_checks"].pop()
                else:
                    report["offline_checks"][-1] = report["offline_checks"][0]
                self.put("qualification.json", report)
                with self.assertRaises(ReleaseError):
                    self.verify()

    def test_raw_consumer_corruption_is_rejected_even_with_updated_log_hash(self):
        name = "npm-offline-oracle"
        result = {
            "results": [{"error": "InvalidInput"}] * 172,
            "exports": ["FixtureExport"],
        }
        content = canonical_json_bytes(result)
        self.files[f"offline/logs/{name}.stdout"] = content
        for row in self.report["offline_checks"]:
            if row["name"] == name:
                row["stdout"] = self.record(content)
        self.put("qualification.json", self.report)
        with self.assertRaisesRegex(ReleaseError, "differs from native oracle"):
            self.verify()

    def test_missing_raw_network_probes_cannot_claim_offline_success(self):
        self.report["network_policy"]["probes"] = []
        self.put("offline/network-policy.json", self.report["network_policy"])
        self.put("qualification.json", self.report)
        with self.assertRaisesRegex(ReleaseError, "offline policy"):
            self.verify()

    def test_shared_view_output_is_rechecked_despite_updated_log_hashes(self):
        changes = {
            "schema": "another-schema.v1",
            "status": "failed",
            "agents": 4,
            "workers": 5,
            "indexed_documents": 5,
            "released": 49,
            "missing_review_abstentions": 0,
            "reviewer": "model-self-review",
            "requires_hol_services": True,
            "unexpected": "field",
        }
        for kind in ("wheel", "sdist", "npm"):
            for field, value in changes.items():
                with self.subTest(kind=kind, field=field):
                    self.setUp()
                    name = f"{kind}-shared-views"
                    raw = {**self.report["shared_view_workflow"], field: value}
                    content = canonical_json_bytes(raw)
                    self.files[f"offline/logs/{name}.stdout"] = content
                    for row in self.report["offline_checks"]:
                        if row["name"] == name:
                            row["stdout"] = self.record(content)
                    self.put("qualification.json", self.report)
                    with self.assertRaisesRegex(ReleaseError, "shared-view"):
                        self.verify()

    def test_shared_view_summary_cannot_hide_absence_or_type_substitution(self):
        for change in ("missing", "count", "boolean-for-integer"):
            with self.subTest(change=change):
                self.setUp()
                if change == "missing":
                    self.report.pop("shared_view_workflow")
                elif change == "count":
                    self.report["shared_view_workflow"]["released"] = 49
                else:
                    self.report["shared_view_workflow"]["workers"] = True
                self.put("qualification.json", self.report)
                with self.assertRaisesRegex(ReleaseError, "shared-view"):
                    self.verify()

    def test_another_archive_or_runtime_cannot_reuse_the_evidence(self):
        self.candidate["artifacts"] = {"archive": "different-digest"}
        with self.assertRaisesRegex(ReleaseError, "different source or archives"):
            self.verify()

    def test_dependency_summary_cannot_substitute_installed_versions(self):
        self.report["runtime_dependencies"]["wheel"]["components"][0]["version"] = (
            "7.36.2"
        )
        self.put("qualification.json", self.report)
        with self.assertRaisesRegex(ReleaseError, "runtime dependency evidence"):
            self.verify()

    def test_sbom_uses_installed_versions_and_requires_complete_dependency_evidence(
        self,
    ):
        native = {
            "darwin-arm64": [
                {
                    "name": "hol-cigar",
                    "version": distribution.VERSION,
                    "license": "Apache-2.0",
                    "dependencies": [],
                }
            ]
        }
        candidate = {"platforms": ["darwin-arm64"], "artifacts": {"fixture.whl": {}}}
        npm = {
            "name": "@hol-org/cigar",
            "version": distribution.VERSION,
            "dependencies": {"@bufbuild/protobuf": "2.11.0"},
            "license": "Apache-2.0",
        }
        wheel = (
            f"Name: hol-cigar\nVersion: {distribution.VERSION}\n"
            "Requires-Dist: protobuf<8,>=6.33.5\nLicense-Expression: Apache-2.0\n\n"
        ).encode()

        def archives(path):
            return (
                {"package/package.json": json.dumps(npm).encode()}
                if str(path).endswith(".tgz")
                else {"fixture.dist-info/METADATA": wheel}
            )

        with mock.patch.object(distribution, "archive_files", side_effect=archives):
            sbom = release.make_sbom(
                Path("fixture"), candidate, [self.report], inventories=native
            )
            refs = {item["purl"] for item in sbom["components"]}
            self.assertIn("pkg:pypi/protobuf@6.33.5", refs)
            self.assertIn("pkg:npm/%40bufbuild/protobuf@2.11.0", refs)
            edges = {item["ref"]: item["dependsOn"] for item in sbom["dependencies"]}
            self.assertIn(
                "pkg:pypi/protobuf@6.33.5",
                edges[f"pkg:pypi/hol-cigar@{distribution.VERSION}"],
            )
            spdx = release.legacy.make_spdx(sbom, "1" * 40, 1, release.PROFILE)
            self.assertTrue(
                any(
                    item["relationshipType"] == "DEPENDS_ON"
                    for item in spdx["relationships"]
                )
            )
            for mutation in ("version", "missing", "license"):
                changed = copy.deepcopy(self.report)
                package = changed["runtime_dependencies"]["npm"]["components"][0]
                if mutation == "version":
                    package["version"] = "2.12.0"
                elif mutation == "missing":
                    changed["runtime_dependencies"]["npm"]["components"] = []
                else:
                    package["license"] = None
                with self.subTest(mutation=mutation), self.assertRaises(ReleaseError):
                    release.make_sbom(
                        Path("fixture"), candidate, [changed], inventories=native
                    )


class RegistryReadbackTests(unittest.TestCase):
    def test_non_registry_urls_are_rejected_before_opening(self):
        for url in (
            "file:///etc/passwd",
            "http://registry.npmjs.org/package.tgz",
            "https://registry.npmjs.org.evil.example/package.tgz",
            "https://user:password@registry.npmjs.org/package.tgz",
        ):
            with (
                self.subTest(url=url),
                mock.patch.object(registry, "urlopen") as opened,
            ):
                with self.assertRaisesRegex(ReleaseError, "unexpected origin"):
                    registry.fetch(url, {"registry.npmjs.org"}, 16)
                opened.assert_not_called()

    def test_redirect_origin_is_checked_before_reading_response_bytes(self):
        response = mock.MagicMock()
        response.url = "https://unrelated.example/package.tgz"
        response.__enter__.return_value = response
        with mock.patch.object(registry, "urlopen", return_value=response):
            with self.assertRaisesRegex(ReleaseError, "redirect changed origin"):
                registry.fetch(
                    "https://registry.npmjs.org/package.tgz", {"registry.npmjs.org"}, 16
                )
        response.read.assert_not_called()

    def test_registry_response_size_is_bounded(self):
        response = mock.MagicMock()
        response.url = "https://registry.npmjs.org/package.tgz"
        response.read.return_value = b"12345"
        response.__enter__.return_value = response
        with mock.patch.object(registry, "urlopen", return_value=response):
            with self.assertRaisesRegex(ReleaseError, "exceeds byte limit"):
                registry.fetch(response.url, {"registry.npmjs.org"}, 4)
        response.read.assert_called_once_with(5)

    def test_published_version_with_old_default_tag_is_not_success(self):
        metadata = {
            "name": "@hol-org/cigar",
            "dist-tags": {"latest": "0.9.4"},
            "versions": {distribution.VERSION: {}},
        }
        with mock.patch.object(registry, "metadata", return_value=metadata):
            with self.assertRaisesRegex(ReleaseError, "default install"):
                registry.readback({"payloads": []}, "npm")

    def test_registry_metadata_cannot_hide_changed_downloaded_bytes(self):
        expected = {
            "file": "archive.tgz",
            "bytes": 4,
            "sha256": hashlib.sha256(b"good").hexdigest(),
        }
        with mock.patch.object(registry, "fetch", return_value=b"evil"):
            with self.assertRaisesRegex(ReleaseError, "signed bytes"):
                registry.check_archive(
                    "https://registry.npmjs.org/archive.tgz",
                    "registry.npmjs.org",
                    expected,
                )

    def test_partial_pypi_publication_cannot_pass(self):
        info = {"name": "hol-cigar", "version": distribution.PYTHON_VERSION}
        with mock.patch.object(
            registry, "metadata", return_value={"info": info, "urls": []}
        ):
            with self.assertRaisesRegex(ReleaseError, "complete seven-wheel"):
                registry.readback({"payloads": []}, "pypi")


class IndependentBuildTests(unittest.TestCase):
    def test_all_platforms_are_required_by_public_release_profile(self):
        self.assertEqual(len(release.PROFILE.payloads), 15)
        self.assertEqual(
            sum(name.endswith(".whl") for name in release.PROFILE.payloads), 7
        )
        self.assertIn(
            f"hol_cigar-{release.distribution.PYTHON_VERSION}-py3-none-win_amd64.whl",
            release.PROFILE.payloads,
        )

    def test_same_build_cannot_be_its_own_comparison(self):
        with self.assertRaisesRegex(ReleaseError, "distinct"):
            distribution.compare_candidates(Path("one"), Path("one"), "1" * 40)

    def test_comparison_joins_both_build_receipts_and_all_seven_platforms(self):
        platforms = distribution.context_platforms.platforms()
        source = {
            "commit": "1" * 40,
            "tree": "2" * 40,
            "source_archive": {
                "file": "source.tar",
                "bytes": 10240,
                "sha256": "3" * 64,
            },
            "contract": {
                "path": "sdk/local-context-release.v1.json",
                "sha256": "4" * 64,
            },
        }
        names = distribution.artifact_names(set(platforms))
        left = {
            "builder": "first",
            "source_binding": source,
            "platforms": sorted(platforms),
            "workers": {
                key: {"worker": {"sha256": hashlib.sha256(key.encode()).hexdigest()}}
                for key in platforms
            },
            "artifacts": {
                name: {"sha256": hashlib.sha256(name.encode()).hexdigest()}
                for name in names
            },
        }
        right = dict(left, builder="second")
        receipt = distribution.compare_verified_builds(left, right, source["commit"])
        self.assertEqual(receipt["source_commit"], source["commit"])
        for key in ("tree", "source_archive", "contract"):
            self.assertEqual(receipt[key], source[key])
        self.assertEqual(
            receipt["candidate_receipts_sha256"],
            {
                row["builder"]: hashlib.sha256(canonical_json_bytes(row)).hexdigest()
                for row in (left, right)
            },
        )
        self.assertEqual(set(receipt["platform_artifacts"]), set(platforms))
        for key, metadata in platforms.items():
            worker = f"native/{key}/{metadata['executable']}"
            wheel = f"hol_cigar-{distribution.PYTHON_VERSION}-py3-none-{metadata['wheel_tag']}.whl"
            artifacts = receipt["platform_artifacts"][key]
            self.assertEqual(
                artifacts[worker], left["workers"][key]["worker"]["sha256"]
            )
            self.assertEqual(artifacts[wheel], left["artifacts"][wheel]["sha256"])
            self.assertEqual(
                set(artifacts), distribution.artifact_names({key}) | {worker}
            )

    def test_different_worker_or_archive_bytes_block_assembly(self):
        left = {
            "builder": "first",
            "source_binding": {"commit": "1" * 40},
            "artifacts": {"archive": "same"},
            "platforms": ["darwin-arm64"],
            "workers": {"darwin-arm64": {"worker": {"sha256": "same"}}},
        }
        for changed in ("artifacts", "workers"):
            right = copy.deepcopy(left)
            right["builder"] = "second"
            if changed == "artifacts":
                right["artifacts"]["archive"] = "different"
            else:
                right["workers"]["darwin-arm64"]["worker"]["sha256"] = "different"
            with (
                self.subTest(changed=changed),
                mock.patch.object(
                    distribution, "verify_candidate", side_effect=[left, right]
                ),
            ):
                with self.assertRaisesRegex(ReleaseError, "bytes differ"):
                    distribution.compare_candidates(Path("one"), Path("two"), "1" * 40)


if __name__ == "__main__":
    unittest.main()
