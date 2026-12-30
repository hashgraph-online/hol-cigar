#!/usr/bin/env python3
"""Install exact distribution archives, then qualify them under an OS network policy.

Preparation may download pinned dependencies. The offline phase executes the Rust
oracle, installed wheel/sdist/npm consumers, diagnostics and complete examples.
No phase calls a model provider or uses an LLM to judge the fixture answers.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import errno
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import socket
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET

from build_context_worker import host_matches
import context_distribution as distribution
import context_platforms
import context_sdk_inputs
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
RUNTIMES = {
    "minimum": {"node": "24.22.1", "python": "3.14.0"},
    "current": {"node": "24.22.1", "python": "3.14.7"},
}
TOOL_POLICY = load_json(ROOT / "sdk/context-toolchain.v1.json")
PROTOBUF_VERSIONS = {
    key: TOOL_POLICY["python"]["protobuf_" + key] for key in ("minimum", "current")
}
PYTHON_REVIEW_DATES = [
    "--exclude-newer-package",
    "pytest=2026-09-25T16:40:00Z",
    "--exclude-newer-package",
    "protobuf=2026-09-25T16:40:00Z",
    "--exclude-newer-package",
    "hatchling=2026-09-25T16:40:00Z",
]
FIREWALL_GROUP = "CIGAR context distribution qualification"
PROV_FILES = (
    "logs/wheel-prov.json",
    "logs/sdist-prov.json",
    "logs/npm-prov.json",
    "logs/wheel-tests.xml",
    "logs/sdist-tests.xml",
    "logs/npm-installed-tests.stdout",
)
REFERENCE_JOURNEYS = {
    f"{runtime}-reference-{app}": (runtime, app)
    for runtime in ("python", "node")
    for app in ("department", "engineering", "launch")
}


def replay_reference_apps(journals: dict) -> dict:
    """Check retained SDK outputs against the fixture and its source-bound oracle."""
    require(
        journals.keys() == REFERENCE_JOURNEYS.keys(),
        "incomplete reference applications",
    )
    evaluate = runpy.run_path(str(ROOT / "benchmarks/reference_app_evidence.py"))[
        "evaluate"
    ]
    fixture = load_json(ROOT / "sdk/fixtures/reference-apps-v1.json")
    checks = {}
    for name, (runtime, app) in REFERENCE_JOURNEYS.items():
        journal = journals[name]
        require(
            isinstance(journal, dict)
            and journal.get("runtime") == runtime
            and journal.get("application") == app,
            f"{name} journal identity differs",
        )
        try:
            checks[name] = evaluate(journal, fixture)
        except (KeyError, TypeError, ValueError) as error:
            raise ReleaseError(
                f"{name} failed the reference application oracle: {error}"
            ) from error
    return checks


def installed_reference_apps(runner, output: Path) -> dict:
    python = executable(output / "wheel-venv", "python")
    npm = output / "npm-consumer"
    launcher = npm / "reference-app.mjs"
    shutil.copyfile(ROOT / "examples/context-reference-apps/node-demo.mjs", launcher)
    fixture = ROOT / "sdk/fixtures/reference-apps-v1.json"
    journals = {}
    for name, (runtime, app) in REFERENCE_JOURNEYS.items():
        if runtime == "python":
            command = [
                python,
                "-I",
                "-m",
                "cigar_sdk.examples.reference_apps",
                app,
                "--fixture",
                fixture,
            ]
        else:
            command = ["node", launcher, app, fixture]
        journals[name] = load_json_bytes(runner.run(name, command, cwd=npm), name)
    return replay_reference_apps(journals)


def validate_python_test_skips(report: ET.ElementTree, *, windows: bool) -> None:
    # Windows has no POSIX poll/fork path. Keep the closed, parametrized case
    # inventory explicit; portable transport/security cases must still execute.
    expected = {}
    if windows:
        expected[
            (
                "tests.test_lifecycle",
                "test_fork_with_owned_locks_rejects_child_and_preserves_parent",
            )
        ] = "POSIX fork contract"
        for name in (
            "test_fragmented_response_and_process_cleanup",
            "test_malformed_actual_pipe_reply_fails_closed_and_reaps[wrong-id]",
            "test_malformed_actual_pipe_reply_fails_closed_and_reaps[invalid]",
            "test_malformed_actual_pipe_reply_fails_closed_and_reaps[partial]",
            "test_malformed_actual_pipe_reply_fails_closed_and_reaps[extra]",
            "test_malformed_actual_pipe_reply_fails_closed_and_reaps[oversize]",
            "test_blocked_raw_write_has_one_deadline_and_bounded_cleanup",
            "test_lease_lock_wait_is_bounded_without_interrupting_worker",
            "test_concurrent_close_never_reuses_a_leased_descriptor",
            "test_interrupted_partial_raw_frame_closes_instead_of_reusing_stream",
            "test_full_accepted_timeout_range_is_supported_by_poll",
            "test_multichunk_valid_response_at_exact_limit_and_one_byte_over[0]",
            "test_multichunk_valid_response_at_exact_limit_and_one_byte_over[1]",
            "test_expired_exchange_does_not_dispatch_or_poison_the_next_request",
            "test_transient_would_block_preserves_the_complete_exchange[read]",
            "test_transient_would_block_preserves_the_complete_exchange[write]",
            "test_short_raw_writes_preserve_one_frame_and_keep_the_graph_usable",
        ):
            expected[("tests.test_direct_transport", name)] = "POSIX poll transport"
        if distribution.VERSION == "0.15.0":
            for name in (
                "test_absent_store_is_unavailable_not_zero",
                "test_active_fixed_files_content_free_and_no_body_reads",
                "test_alias_type_hardlink_and_file_permissions_refuse",
                "test_real_same_bytes_replacement_between_sweeps_refuses",
                "test_structural_safe_integer_and_total_overflow_refuse",
                "test_opt_in_cli_preserves_defaults_and_rejects_memory",
            ):
                expected[("tests.test_operational_store_size", name)] = (
                    "requires POSIX doctor ownership profile"
                )
            # Only the new tests exercising POSIX descriptors, pipe selection
            # or private receipt permissions may skip. Check the wire codec,
            # parsers and unsupported-platform refusal separately below.
            for name in (
                "test_pinned_descriptors_require_an_unchanged_regular_file",
                "test_helper_preserves_bytes_and_refuses_to_replace_receipts",
                "test_failed_helper_retains_bounded_output_and_joins_original_child[nonzero]",
                "test_failed_helper_retains_bounded_output_and_joins_original_child[overflow]",
                "test_failed_admission_reaps_child_and_publishes_only_the_primary_error",
                "test_pipe_write_preserves_attempt_and_timeout_progress",
                "test_first_init_is_recorded_exactly_once_and_graceful_close_is_terminal",
                "test_expired_handoff_proves_no_initial_dispatch",
                "test_conflicting_init_receipt_never_retries_or_overwrites",
            ):
                expected[("tests.test_native_lifecycle", name)] = (
                    "POSIX native observation profile"
                )
            for name in (
                "test_linux_observation_binds_one_process",
                "test_darwin_observation_reads_only_argc_and_checks_identity",
            ):
                expected[("tests.test_native_observation", name)] = (
                    "requires POSIX file descriptors"
                )
    actual = {}
    for case in report.iter("testcase"):
        skipped = case.find("skipped")
        if skipped is None:
            continue
        key = (case.get("classname"), case.get("name"))
        require(key not in actual, "duplicate skipped Python installed test")
        actual[key] = skipped.get("message")
    require(actual == expected, "Python installed tests were unexpectedly skipped")
    if windows:
        required = {
            ("tests.test_context.LocalContextTests", name)
            for name in (
                "test_portable_deadline_closes_the_stalled_worker_and_exchange_thread",
                "test_deadline_kills_worker_including_blocked_pipe_writes",
            )
        }
        if distribution.VERSION == "0.15.0":
            required.add(
                (
                    "tests.test_operational_store_size",
                    "test_unsupported_profile_never_opens_store",
                )
            )
            for name in (
                "test_identity_and_record_codec_are_strict",
                "test_unsupported_admission_refuses_before_open_or_spawn",
                "test_prepare_pinned_window_rejects_wrong_worker_mode_and_parent[--graph]",
                "test_prepare_pinned_window_rejects_wrong_worker_mode_and_parent[--broker]",
                "test_secondary_cleanup_error_does_not_mask_handoff_failure",
            ):
                required.add(("tests.test_native_lifecycle", name))
            for name in (
                "test_linux_stat_handles_parentheses_and_rejects_invalid_samples",
                "test_linux_observer_refuses_invalid_frames",
                "test_darwin_rejects_missing_or_unbounded_fields",
                "test_unsupported_profile_and_invalid_pids_fail_before_os_reads",
            ):
                required.add(("tests.test_native_observation", name))
        executed = []
        for case in report.iter("testcase"):
            key = (case.get("classname"), case.get("name"))
            if key in required:
                require(
                    all(
                        case.find(kind) is None
                        for kind in ("skipped", "failure", "error")
                    ),
                    "required portable transport test did not pass",
                )
                executed.append(key)
        require(
            set(executed) == required and len(executed) == len(required),
            "required portable transport tests were not executed exactly once",
        )


WINDOWS_POSIX_NODE_DOCTOR_CASES = frozenset(
    (
        "absent database is unavailable rather than zero",
        "active files report content-free logical lengths and incompatible WAL explicitly",
        "symlink type hardlink and file permissions refuse",
        "actual same-bytes replacement between metadata sweeps refuses",
        "structural safe integer and total overflow refuse without huge files",
        "opt-in report preserves defaults and rejects memory profile",
    )
)


def validate_windows_node_tests(tap: str) -> None:
    """Only the six POSIX ownership probes may skip on the Windows host."""
    lines = tap.splitlines()
    skipped = []
    passed = []
    for line in lines:
        match = re.fullmatch(r"ok [0-9]+ - (.+)", line)
        if match:
            name, directive, _ = match[1].partition(" # SKIP")
            (skipped if directive else passed).append(name)
    require(
        sorted(skipped) == sorted(WINDOWS_POSIX_NODE_DOCTOR_CASES)
        and all(
            lines.count(line) == 1
            for line in ("# skipped 6", "# fail 0", "# cancelled 0", "# todo 0")
        ),
        "Windows Node installed tests failed or were unexpectedly skipped",
    )
    mandatory = {
        "unsupported profile does not inspect a nonexistent directory",
        "valid closed native result and filtered synthetic environment",
        "known native refusal still requires reconciliation and never retries",
        "real channel handlers with benign Node responder (signal)",
        *(
            f"actual {mode} offline copies preserve evidence and historical receipt"
            for mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1")
        ),
        *(
            f"unknown {case} stops worker and preserves output uncertainty"
            for case in (
                "duplicate keys",
                "escaped duplicate",
                "extra output",
                "oversized stdout",
                "oversized stderr",
                "nonzero exit",
                "fake success",
                "wrong mode",
                "timeout",
            )
        ),
    }
    require(
        all(passed.count(name) == 1 for name in mandatory),
        "mandatory portable Windows Node case missing or duplicated",
    )


def executable(venv: Path, name: str) -> Path:
    return (
        venv
        / ("Scripts" if os.name == "nt" else "bin")
        / (name + ".exe" if os.name == "nt" else name)
    )


def python_test_worker(kind: str, venv: Path, platform_id: str, worker: Path) -> Path:
    """Use the installed wheel's verified payload, or the sdist's explicit worker."""
    require(kind in {"wheel", "sdist"}, "unknown Python installation kind")
    require(
        worker.is_absolute()
        and worker.is_file()
        and worker.resolve() == worker
        and not (worker.parent / "manifest.json").is_symlink(),
        "source-bound candidate worker is required",
    )
    expected = load_json(worker.parent / "manifest.json")
    if kind == "wheel":
        library = (
            venv / "Lib"
            if platform_id.startswith("win32-")
            else venv
            / "lib"
            / f"python{sys.version_info.major}.{sys.version_info.minor}"
        )
        directory = library / "site-packages/cigar_sdk/_native" / platform_id
        selected = directory / worker.name
        require(
            selected.is_file()
            and not selected.is_symlink()
            and selected.resolve() == selected.absolute()
            and selected.resolve().is_relative_to(venv.resolve())
            and not (directory / "manifest.json").is_symlink()
            and (directory / "manifest.json").resolve().is_relative_to(venv.resolve()),
            "installed wheel worker is missing or escapes its environment",
        )
    else:
        selected = worker
    require(
        load_json(selected.parent / "manifest.json") == expected
        and distribution.file_record(selected)["sha256"] == expected["sha256"],
        "installed test worker differs from the source-bound native manifest",
    )
    return selected


def node_test_worker(test_copy: Path, platform_id: str, worker: Path) -> Path:
    """Authenticate the native payload copied from the installed npm package."""
    metadata = context_platforms.platforms()[platform_id]
    require(
        worker.is_absolute()
        and worker.name == metadata["executable"]
        and worker.is_file()
        and worker.resolve() == worker
        and not (worker.parent / "manifest.json").is_symlink(),
        "source-bound candidate worker is required",
    )
    expected = load_json(worker.parent / "manifest.json")
    selected = test_copy / "native" / platform_id / metadata["executable"]
    manifest = selected.parent / "manifest.json"
    require(
        test_copy.is_absolute()
        and test_copy.resolve() == test_copy
        and selected.is_file()
        and not selected.is_symlink()
        and selected.resolve() == selected.absolute()
        and selected.resolve().is_relative_to(test_copy)
        and not manifest.is_symlink()
        and manifest.resolve().is_relative_to(test_copy),
        "installed npm test worker is missing or escapes its package",
    )
    require(
        load_json(manifest) == expected
        and distribution.file_record(worker)["sha256"] == expected["sha256"]
        and distribution.file_record(selected)["sha256"] == expected["sha256"],
        "installed npm test worker differs from the source-bound native manifest",
    )
    return selected


def runtime_versions() -> dict:
    return {
        "python": platform.python_version(),
        "node": subprocess.check_output(["node", "--version"], text=True, timeout=30)
        .strip()
        .removeprefix("v"),
    }


def environment(output: Path) -> dict:
    # Tests cannot accidentally resolve the source SDK through a caller override.
    result = os.environ.copy()
    result.pop("CIGAR_TEST_WORKER", None)
    result.pop("CIGAR_TEST_STALLED_WORKER", None)
    result.pop("CIGAR_TEST_OTEL_PACKAGE", None)
    result["PYTHONPATH"] = ""
    result["PYTHONIOENCODING"] = "utf-8"
    result["npm_config_cache"] = str(output / "npm-cache")
    return result


def stage_python_inputs(runner, output: Path, uv: str, requirements: list[str]) -> None:
    # Fetch dependencies before creating the consumer environments. An empty,
    # cell-specific cache prevents a publisher environment from supplying inputs.
    runner.environment["UV_CACHE_DIR"] = str(output / "python-input-cache")
    inputs = output / "python-inputs-venv"
    runner.run("python-inputs-venv", [uv, "venv", "--python", sys.executable, inputs])
    runner.run(
        "python-inputs-install",
        [
            uv,
            "pip",
            "install",
            "--python",
            executable(inputs, "python"),
            *requirements,
            f"hatchling=={TOOL_POLICY['python']['hatchling']}",
            *PYTHON_REVIEW_DATES,
        ],
    )


def installed_test_dependencies(root: Path) -> list[str]:
    """Install exact locked roots for every mandatory Python installed-test group."""
    locked = tomllib.loads((root / "sdk/python/uv.lock").read_text())
    project = tomllib.loads((root / "sdk/python/pyproject.toml").read_text())
    versions = {}
    require(
        isinstance(locked.get("package"), list),
        "test dependency lock package list missing",
    )
    groups_document = project.get("dependency-groups")
    require(
        isinstance(groups_document, dict),
        "mandatory dependency-groups document missing",
    )
    for item in locked["package"]:
        name = item["name"].lower().replace("_", "-")
        require(name not in versions, "ambiguous test dependency lock entry")
        versions[name] = item["version"]
    required = {"pytest", "hypothesis"}
    groups = {"prov-test": {"prov", "rdflib"}, "telemetry-test": {"opentelemetry-sdk"}}
    for group, expected in groups.items():
        entries = groups_document.get(group)
        require(
            isinstance(entries, list) and bool(entries),
            "mandatory installed-test group missing",
        )
        names = set()
        for requirement in entries:
            require(
                isinstance(requirement, str) and requirement.count("==") == 1,
                "installed-test group requires exact locked versions",
            )
            name, version = requirement.split("==")
            name = name.lower().replace("_", "-")
            require(name not in names, "duplicate installed-test group root")
            names.add(name)
            require(
                versions.get(name) == version, "installed-test group differs from lock"
            )
            required.add(name)
        require(names == expected, "mandatory installed-test group roots differ")
    require(required <= versions.keys(), "mandatory test dependency missing from lock")
    return [f"{name}=={versions[name]}" for name in sorted(required)]


def installed_node_test_dependencies(
    root: Path, manifest_path: Path | None
) -> list[Path]:
    """Authenticate test-only local tarballs against the committed pnpm lock."""
    require(manifest_path is not None, "test-only Node dependency manifest required")
    manifest_path = manifest_path.absolute()
    require(
        all(
            not ancestor.is_symlink()
            for ancestor in (manifest_path, *manifest_path.parents)
        ),
        "Node test manifest path contains symlink",
    )
    require(
        manifest_path.is_file() and 0 <= manifest_path.stat().st_size <= 65536,
        "Node test manifest exceeds input bound",
    )
    manifest = load_json(manifest_path)
    lock = (root / "pnpm-lock.yaml").read_bytes()
    require(
        manifest.get("schema") == "cigar.installed-node-test-dependencies.v1",
        "unsupported Node test dependency manifest",
    )
    require(
        manifest.get("source_lock_sha256") == hashlib.sha256(lock).hexdigest(),
        "Node test dependency lock changed",
    )
    package = load_json(root / "sdk/typescript/package.json")
    metrics = package["devDependencies"]["@opentelemetry/sdk-metrics"]
    names = {
        "@opentelemetry/api",
        "@opentelemetry/core",
        "@opentelemetry/resources",
        "@opentelemetry/sdk-metrics",
        "@opentelemetry/semantic-conventions",
        "@bufbuild/protobuf",
    }
    rows = manifest.get("packages")
    require(
        isinstance(rows, list) and len(rows) == len(names),
        "incomplete Node test closure",
    )
    seen, archives = set(), []
    for row in rows:
        name, version = row["name"], row["version"]
        require(
            name in names and name not in seen,
            "duplicate or unexpected Node test dependency",
        )
        seen.add(name)
        if name == "@opentelemetry/sdk-metrics":
            require(version == metrics, "Node metrics version differs from source")
        pattern = (
            r"(?m)^  '"
            + re.escape(name + "@" + version)
            + r"':\n    resolution: \{integrity: (sha512-[A-Za-z0-9+/=]+)\}"
        )
        matches = re.findall(pattern, lock.decode())
        require(
            len(matches) == 1 and matches[0] == row["integrity"],
            "Node test dependency differs from lock",
        )
        archive = Path(row["path"]).absolute()
        require(
            all(not ancestor.is_symlink() for ancestor in (archive, *archive.parents)),
            "Node test archive path contains symlink",
        )
        require(
            type(row.get("bytes")) is int and 0 <= row["bytes"] <= 16 * 1024 * 1024,
            "Node test archive registered size exceeds bound",
        )
        require(
            archive.is_file() and archive.stat().st_size == row["bytes"],
            "Node test archive size differs before reading",
        )
        require(
            distribution.file_record(archive)
            == {"bytes": row["bytes"], "sha256": row["sha256"]},
            "Node test archive changed",
        )
        body = archive.read_bytes()
        require(
            "sha512-" + base64.b64encode(hashlib.sha512(body).digest()).decode()
            == row["integrity"],
            "Node test archive integrity differs from lock",
        )
        info = json.loads(distribution.archive_files(archive)["package/package.json"])
        require(
            info["name"] == name and info["version"] == version,
            "Node archive package identity differs",
        )
        archives.append(archive)
    require(seen == names, "missing Node test dependency")
    return archives


def installed_node_runtime_dependencies(
    root: Path, manifest_path: Path | None, candidate_archive: Path
) -> list[Path]:
    """Select exact runtime archives from the authenticated local input closure.

    Supplying the archives as direct install inputs avoids relying on npm cache
    packuments. Test-only dependencies remain in their separate project.
    """
    archives = installed_node_test_dependencies(root, manifest_path)
    candidate_archive = candidate_archive.absolute()
    require(
        all(
            not path.is_symlink()
            for path in (candidate_archive, *candidate_archive.parents)
        ),
        "npm candidate archive path contains symlink",
    )
    package = json.loads(
        distribution.archive_files(candidate_archive)["package/package.json"]
    )
    source = load_json(root / "sdk/typescript/package.json")
    require(
        package["name"] == source["name"] == "@hol-org/cigar"
        and package["version"] == source["version"] == distribution.VERSION,
        "npm runtime archive identity differs from source",
    )
    require(
        isinstance(package.get("dependencies", {}), dict)
        and package.get("dependencies", {}) == source.get("dependencies", {}),
        "npm runtime requirements differ from source",
    )
    catalog = {}
    for archive in archives:
        info = json.loads(distribution.archive_files(archive)["package/package.json"])
        require(info["name"] not in catalog, "duplicate npm runtime archive identity")
        catalog[info["name"]] = (archive, info)
    selected, requirements = {}, {}
    pending = list(package.get("dependencies", {}).items())
    require(
        not package.get("optionalDependencies") and not package.get("peerDependencies"),
        "unregistered optional or peer npm runtime dependency",
    )
    while pending:
        name, version = pending.pop()
        require(
            isinstance(name, str)
            and isinstance(version, str)
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?", version)
            is not None,
            "npm runtime dependency requires an exact version",
        )
        require(
            name not in requirements or requirements[name] == version,
            "conflicting npm runtime dependency versions",
        )
        requirements[name] = version
        if name in selected:
            continue
        require(name in catalog, "npm runtime dependency archive is missing")
        archive, info = catalog[name]
        require(info["version"] == version, "npm runtime archive version differs")
        require(
            not info.get("optionalDependencies") and not info.get("peerDependencies"),
            "unregistered optional or peer npm runtime dependency",
        )
        selected[name] = archive
        dependencies = info.get("dependencies", {})
        require(isinstance(dependencies, dict), "invalid npm runtime dependency map")
        pending.extend(dependencies.items())
    return [selected[name] for name in sorted(selected)]


def prepare(args) -> None:
    require(
        host_matches(args.platform),
        "installed tests must execute on their declared OS/architecture/libc",
    )
    candidate = args.candidate.absolute()
    report = distribution.verify_candidate(candidate, release=not args.allow_diagnostic)
    require(
        args.platform in report["platforms"], "candidate does not include this platform"
    )
    versions = runtime_versions()
    require(
        versions == RUNTIMES[args.runtime],
        "test runtimes differ from the declared pinned pair",
    )
    context_sdk_inputs.require_unchanged(
        ROOT, report["source_binding"], allow_dirty=report["diagnostic"]
    )
    test_dependencies = installed_test_dependencies(ROOT)
    node_test_archives = installed_node_test_dependencies(
        ROOT, args.node_test_dependency_manifest
    )
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    runner = distribution.Runner(output, environment(output))
    configs = output / "owned-npm-configs"
    configs.mkdir(mode=0o700)
    for name in ("user.npmrc", "global.npmrc"):
        (configs / name).write_bytes(b"")
        (configs / name).chmod(0o600)
    runner.environment["npm_config_userconfig"] = str(configs / "user.npmrc")
    runner.environment["npm_config_globalconfig"] = str(configs / "global.npmrc")

    metadata = context_platforms.platforms()[args.platform]
    worker = (
        candidate
        / "workers"
        / args.platform
        / "native"
        / args.platform
        / metadata["executable"]
    )
    worker.chmod(0o755)
    fixture_name = "stalled-worker.exe" if os.name == "nt" else "stalled-worker"
    fixture = (
        args.stalled_worker
        or candidate / "workers" / args.platform / "oracle" / fixture_name
    )
    require(
        fixture.is_file(),
        "transport timeout fixture is required; no skipped timeout tests",
    )
    fixture.chmod(0o755)
    runner.environment["CIGAR_TEST_STALLED_WORKER"] = str(fixture)
    binaries = {
        str(Path(sys.executable).resolve()),
        str(Path(shutil.which("node")).resolve()),
        str(worker),
    }
    archives = candidate / "artifacts"
    requirements = [*test_dependencies, f"protobuf=={PROTOBUF_VERSIONS[args.runtime]}"]
    stage_python_inputs(runner, output, args.uv, requirements)
    dependency_receipts = {}
    for kind, archive in (
        (
            "wheel",
            archives
            / f"hol_cigar-{distribution.PYTHON_VERSION}-py3-none-{metadata['wheel_tag']}.whl",
        ),
        ("sdist", archives / f"hol_cigar-{distribution.PYTHON_VERSION}.tar.gz"),
    ):
        venv = output / (kind + "-venv")
        runner.run(kind + "-venv", [args.uv, "venv", "--python", sys.executable, venv])
        python = executable(venv, "python")
        if kind == "sdist":
            runner.environment["CIGAR_ALLOW_PORTABLE_WHEEL"] = "1"
        else:
            runner.environment.pop("CIGAR_ALLOW_PORTABLE_WHEEL", None)
        runner.run(
            kind + "-install",
            [
                args.uv,
                "pip",
                "install",
                "--offline",
                "--python",
                python,
                archive,
                *requirements,
                *PYTHON_REVIEW_DATES,
            ],
        )
        dependency_receipts[kind] = json.loads(
            runner.run(
                kind + "-dependencies",
                [
                    python,
                    ROOT / "scripts/release/context_dependency_evidence.py",
                    "python",
                ],
                cwd=output,
            )
        )
        runner.environment["CIGAR_TEST_WORKER"] = str(
            python_test_worker(kind, venv, args.platform, worker)
        )
        if distribution.VERSION == "0.15.0":
            runner.environment["CIGAR_TEST_PROV_OUTPUT"] = str(
                output / "logs" / f"{kind}-prov.json"
            )
        result = runner.run(
            kind + "-tests",
            [
                python,
                "-m",
                "pytest",
                ROOT / "sdk/python/tests",
                "-q",
                "--junitxml",
                output / "logs" / f"{kind}-tests.xml",
            ],
            cwd=output,
        ).decode()
        # This JUnit file is generated by the trusted pytest invocation immediately above.
        junit_report = ET.parse(output / "logs" / f"{kind}-tests.xml")  # fmt: skip # nosemgrep: python.lang.security.use-defused-xml-parse.use-defused-xml-parse
        require("passed" in result, "Python installed tests did not pass")
        validate_python_test_skips(junit_report, windows=os.name == "nt")
        runner.run(
            kind + "-legacy-entrypoint",
            [executable(venv, "cigar-qualify-bundle")],
            cwd=output,
        )
        binaries.update((str(python), str(executable(venv, "cigar-context"))))
        for item in venv.rglob(metadata["executable"]):
            binaries.add(str(item))
    runner.environment.pop("CIGAR_TEST_WORKER", None)
    npm = output / "npm-consumer"
    npm.mkdir()
    (npm / "package.json").write_text('{"private":true,"type":"module"}\n')
    command = distribution.npm_command(args.npm)
    test_dependencies_project = output / "npm-test-dependencies"
    test_dependencies_project.mkdir()
    (test_dependencies_project / "package.json").write_text(
        '{"private":true,"type":"module"}\n'
    )
    runner.run(
        "npm-test-dependencies-install",
        [
            *command,
            "install",
            "--offline",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            *node_test_archives,
        ],
        cwd=test_dependencies_project,
    )
    runner.environment["CIGAR_TEST_OTEL_PACKAGE"] = str(
        test_dependencies_project / "package.json"
    )
    runner.run(
        "npm-install",
        [
            *command,
            "install",
            "--offline",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            *installed_node_runtime_dependencies(
                ROOT,
                args.node_test_dependency_manifest,
                archives / f"hol-org-cigar-{distribution.VERSION}.tgz",
            ),
            archives / f"hol-org-cigar-{distribution.VERSION}.tgz",
        ],
        cwd=npm,
    )
    dependency_receipts["npm"] = json.loads(
        runner.run(
            "npm-dependencies",
            [
                sys.executable,
                ROOT / "scripts/release/context_dependency_evidence.py",
                "npm",
                "--directory",
                npm,
            ],
        )
    )
    shutil.copyfile(
        ROOT / "scripts/release/context-sdk-consumer.mjs", npm / "consumer.mjs"
    )
    installed = npm / "node_modules/@hol-org/cigar"
    require(
        not (installed / "dist/tests").exists(),
        "npm consumer unexpectedly contains source tests",
    )
    binaries.add(str(installed / "native" / args.platform / metadata["executable"]))
    test_copy = output / "npm-installed-tests"
    shutil.copytree(installed, test_copy)
    shutil.copytree(
        npm / "node_modules/@bufbuild", test_copy / "node_modules/@bufbuild"
    )
    shutil.copytree(candidate / "typescript-tests", test_copy / "dist/tests")
    # The remote SDK fixture files are test-only inputs, not runtime services.
    shutil.copytree(ROOT / "sdk/fixtures", output / "fixtures")
    for name in ("workflow-context-session.v1.json", "capabilities-v1.json"):
        shutil.copyfile(ROOT / "sdk" / name, output / name)
    runner.environment["CIGAR_TEST_WORKER"] = str(
        node_test_worker(test_copy, args.platform, worker)
    )
    if distribution.VERSION == "0.15.0":
        runner.environment["CIGAR_TEST_PROV_OUTPUT"] = str(
            output / "logs/npm-prov.json"
        )
        runner.environment["CIGAR_PROV_FIXTURES"] = str(output / "fixtures")
    result = runner.run(
        "npm-installed-tests",
        [
            "node",
            "--test",
            "--test-reporter=tap",
            *sorted((test_copy / "dist/tests").glob("*.test.js")),
        ],
        cwd=output,
    ).decode()
    if distribution.VERSION == "0.15.0" and args.platform == "win32-x64":
        validate_windows_node_tests(result)
    else:
        require(
            "# fail 0" in result and "# skipped 0" in result,
            "TypeScript installed tests failed or were skipped",
        )
    runner.environment.pop("CIGAR_TEST_WORKER", None)
    runner.environment.pop("CIGAR_TEST_PROV_OUTPUT", None)
    cases = build_cases(ROOT)
    (output / "cases.json").write_bytes(canonical_json_bytes(cases))
    # The native Rust oracle must also execute within the offline policy.
    oracle = (
        candidate
        / "workers"
        / args.platform
        / "oracle"
        / ("cigar-context.exe" if os.name == "nt" else "cigar-context")
    )
    oracle.chmod(0o755)
    binaries.add(str(oracle))
    (output / "programs.json").write_bytes(canonical_json_bytes(sorted(binaries)))
    document = {
        "schema": "cigar.context-distribution-install.v1",
        "status": "installed-tests-passed",
        "candidate": str(candidate),
        "candidate_sha256": distribution.file_record(candidate / "candidate.json")[
            "sha256"
        ],
        "candidate_artifacts": report["artifacts"],
        "source_binding": report["source_binding"],
        "platform": args.platform,
        "runtime": args.runtime,
        "versions": versions,
        "diagnostic": report["diagnostic"],
        "npm_command": command,
        "checks": runner.checks,
        "runtime_dependencies": dependency_receipts,
        "cases": distribution.file_record(output / "cases.json"),
        "programs": distribution.file_record(output / "programs.json"),
    }
    if distribution.VERSION == "0.15.0":
        document["prov_files"] = {
            name: distribution.file_record(output / name) for name in PROV_FILES
        }
    if not report["diagnostic"]:
        document["platform_artifacts"] = distribution.platform_artifacts(
            report, args.platform
        )
    (output / "prepare.json").write_bytes(canonical_json_bytes(document))
    print(
        json.dumps(
            {
                "status": document["status"],
                "platform": args.platform,
                "versions": versions,
            }
        )
    )


def network_policy(
    output: Path, platform_id: str, *, broker_loopback: bool = False
) -> dict:
    policy = {"provider_calls": 0}
    if platform_id.startswith("darwin-"):
        policy["kind"] = (
            "macos-sandbox-broker-loopback"
            if broker_loopback
            else "macos-sandbox-deny-network"
        )
        addresses = ["1.1.1.1"] if broker_loopback else ["1.1.1.1", "127.0.0.1"]
        errors = {errno.EPERM, errno.EACCES}
    elif platform_id.startswith("linux-"):
        require(
            {path.name for path in Path("/sys/class/net").iterdir()} == {"lo"},
            "Linux offline phase requires an isolated network namespace with only loopback",
        )
        policy["kind"] = "linux-network-namespace-none"
        addresses = ["1.1.1.1"]
        errors = {errno.ENETUNREACH, errno.EACCES, errno.EPERM}
    else:
        policy["kind"] = "windows-outbound-program-firewall"
        script = (
            "$ErrorActionPreference='Stop'; "
            "$profiles=@(Get-NetFirewallProfile | Select-Object Name,@{Name='Enabled';Expression={$_.Enabled -eq 'True'}}); "
            f"$rules=@(Get-NetFirewallRule -Group '{FIREWALL_GROUP}' | "
            "ForEach-Object { $rule=$_; $filter=$rule | Get-NetFirewallApplicationFilter; "
            "[pscustomobject]@{Program=$filter.Program; Enabled=[string]$rule.Enabled; "
            "Action=[string]$rule.Action; Direction=[string]$rule.Direction}}); "
            "@{profiles=$profiles;rules=$rules} | ConvertTo-Json -Depth 5 -Compress"
        )
        state = json.loads(
            subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                timeout=30,
            )
        )
        require(
            len(state["profiles"]) == 3
            and all(row["Enabled"] for row in state["profiles"]),
            "Windows firewall profiles must be enabled",
        )
        blocked = {
            os.path.normcase(row["Program"])
            for row in state["rules"]
            if row["Enabled"] == "True"
            and row["Action"] == "Block"
            and row["Direction"] == "Outbound"
        }
        required = {
            os.path.normcase(name) for name in load_json(output / "programs.json")
        }
        require(
            required <= blocked,
            "Windows outbound deny rules do not cover every tested executable",
        )
        policy["verified_rules"] = state
        policy["limitation"] = (
            "Program firewall denies external outbound traffic; Windows loopback filtering is not claimed."
        )
        addresses = ["1.1.1.1"]
        errors = {errno.EACCES, errno.EPERM, errno.ETIMEDOUT, 10013, 10060}
    probes = []
    for address in addresses:
        try:
            with socket.create_connection((address, 443), timeout=2):
                raise ReleaseError("offline phase unexpectedly has network access")
        except OSError as error:
            require(
                isinstance(error, TimeoutError)
                and platform_id == "win32-x64"
                or error.errno in errors,
                "network probe did not demonstrate the required OS denial",
            )
            probes.append({"address": address, "errno": error.errno, "denied": True})
    return policy | {"probes": probes}


def offline_reference_apps(output: Path, policy: dict) -> None:
    directory = output / "reference-offline"
    directory.mkdir()
    runner = distribution.Runner(directory, environment(output))
    apps = installed_reference_apps(runner, output)
    receipt = {
        "prepare": distribution.file_record(output / "prepare.json"),
        "network_policy": policy,
        "apps": apps,
        "checks": runner.checks,
    }
    (directory / "reference.json").write_bytes(canonical_json_bytes(receipt))


def offline(args) -> None:
    output = args.output.absolute()
    prepared = load_json(output / "prepare.json")
    require(
        prepared["status"] == "installed-tests-passed",
        "installed preparation did not pass",
    )
    require(
        prepared["versions"] == runtime_versions(), "runtime changed after installation"
    )
    require(
        host_matches(prepared["platform"]),
        "offline phase moved to a different platform",
    )
    candidate = Path(prepared["candidate"])
    require(
        distribution.file_record(candidate / "candidate.json")["sha256"]
        == prepared["candidate_sha256"],
        "candidate changed after installation",
    )
    require(
        distribution.file_record(output / "cases.json") == prepared["cases"],
        "comparison cases changed",
    )
    require(
        distribution.file_record(output / "programs.json") == prepared["programs"],
        "network program inventory changed",
    )
    directory = output / "offline"
    directory.mkdir()
    policy = network_policy(output, prepared["platform"])
    (directory / "network-policy.json").write_bytes(canonical_json_bytes(policy))
    runner = distribution.Runner(directory, environment(output))
    key = prepared["platform"]
    metadata = context_platforms.platforms()[key]
    worker = candidate / "workers" / key / "native" / key / metadata["executable"]
    oracle = (
        candidate
        / "workers"
        / key
        / "oracle"
        / ("cigar-context.exe" if os.name == "nt" else "cigar-context")
    )
    cases = load_json(output / "cases.json")
    expected = []
    for case in cases:
        result = subprocess.run(
            [str(oracle)],
            input=canonical_json_bytes(case),
            capture_output=True,
            timeout=30,
        )
        if result.returncode:
            error = result.stderr.decode().strip().removeprefix("Error: ")
            require(
                error
                in {
                    "RequiredUnavailable",
                    "BudgetUnsatisfiable",
                    "LimitExceeded",
                    "InvalidInput",
                },
                "unexpected Rust oracle failure",
            )
            expected.append({"error": error})
        else:
            expected.append({"snapshot": json.loads(result.stdout)})
    (directory / "rust-oracle.json").write_bytes(canonical_json_bytes(expected))
    results, demos, shared_views = {}, {}, {}
    for kind in ("wheel", "sdist", "npm"):
        if kind == "npm":
            cwd = output / "npm-consumer"
            command = ["node", "consumer.mjs", output / "cases.json"]
            cli = [*prepared["npm_command"], "exec", "--offline", "--", "cigar-context"]
            explicit = []
        else:
            cwd = output
            venv = output / (kind + "-venv")
            command = [
                executable(venv, "python"),
                "-I",
                "-X",
                "utf8",
                ROOT / "scripts/release/context_sdk_consumer.py",
                output / "cases.json",
            ]
            explicit = ["--worker", str(worker)] if kind == "sdist" else []
            if explicit:
                command.append(worker)
            cli = [executable(venv, "cigar-context")]
        response = json.loads(runner.run(kind + "-offline-oracle", command, cwd=cwd))
        if kind != "npm":
            require(
                Path(response["module"]).resolve().is_relative_to(venv.resolve()),
                "consumer imported a source-tree SDK",
            )
        results[kind] = response
        require(
            len(response["results"]) == len(expected), "consumer case count differs"
        )
        for actual, reference in zip(response["results"], expected, strict=True):
            require(
                ({"snapshot": actual["snapshot"]} if "snapshot" in actual else actual)
                == reference,
                "installed consumer differs from Rust oracle",
            )
        doctor = json.loads(
            runner.run(kind + "-doctor", [*cli, "doctor", "--json", *explicit], cwd=cwd)
        )
        require(
            doctor["status"] == "ready"
            and doctor["compile_verified"] is True
            and doctor["capabilities"]["requires_hol_services"] is False,
            "installed diagnostic did not perform a standalone compile",
        )
        demos[kind] = json.loads(
            runner.run(kind + "-demo", [*cli, "demo", "--json", *explicit], cwd=cwd)
        )
        require(
            demos[kind]["status"] == "passed"
            and demos[kind]["reviewer"] == "scripted-fixture",
            "complete installed workflow failed",
        )
        if kind == "npm":
            view_command = [
                "node",
                "--input-type=module",
                "-e",
                'import {runSharedViews} from "@hol-org/cigar/examples/shared-views"; '
                "console.log(JSON.stringify(await runSharedViews()));",
            ]
        else:
            view_command = [
                executable(venv, "python"),
                "-m",
                "cigar_sdk.examples.shared_views",
                *explicit,
            ]
        shared_views[kind] = json.loads(
            runner.run(kind + "-shared-views", view_command, cwd=cwd)
        )
        require(
            shared_views[kind]["status"] == "passed"
            and shared_views[kind]["agents"] == 5
            and shared_views[kind]["workers"] == 1
            and shared_views[kind]["released"]
            == shared_views[kind]["missing_review_abstentions"]
            == 50,
            "installed five-agent shared-view workflow failed",
        )
        missing = json.loads(
            runner.run(
                kind + "-missing-worker",
                [
                    *cli,
                    "doctor",
                    "--json",
                    "--worker",
                    str(output / "PRIVATE_MISSING_WORKER"),
                ],
                cwd=cwd,
                expected_exit=1,
            )
        )
        require(
            missing["error_code"] == "WorkerUnavailable"
            and missing["capabilities"]["worker_available"] is False
            and "PRIVATE_MISSING_WORKER" not in json.dumps(missing),
            "missing worker diagnostic misclassified or leaked its path",
        )
    require(
        results["wheel"]["results"]
        == results["sdist"]["results"]
        == results["npm"]["results"],
        "SDK rendered outputs differ",
    )
    require(
        demos["wheel"] == demos["sdist"] == demos["npm"],
        "SDK complete workflow results differ",
    )
    require(
        shared_views["wheel"] == shared_views["sdist"] == shared_views["npm"],
        "SDK shared-view workflow results differ",
    )
    report = {
        "schema": "cigar.context-distribution-qualification.v1",
        "status": "passed",
        "release_ready": False,
        "diagnostic": prepared["diagnostic"],
        "source_binding": prepared["source_binding"],
        "platform": key,
        "runtime": prepared["runtime"],
        "versions": prepared["versions"],
        "candidate_artifacts": prepared["candidate_artifacts"],
        "network_policy": policy,
        "cases": len(cases),
        "comparisons": len(cases) * 3,
        "rust_successes": sum("snapshot" in row for row in expected),
        "expected_errors": sum("error" in row for row in expected),
        "all_rendered_outputs_equal": True,
        "full_workflow_checks": demos["npm"]["checks"],
        "shared_view_workflow": shared_views["npm"],
        "legacy_exports": {key: value["exports"] for key, value in results.items()},
        "installation_checks": prepared["checks"],
        "runtime_dependencies": prepared["runtime_dependencies"],
        "offline_checks": runner.checks,
    }
    if distribution.VERSION == "0.15.0":
        if not key.startswith("darwin-"):
            offline_reference_apps(output, policy)
        reference = load_json(output / "reference-offline/reference.json")
        require(
            reference["prepare"] == distribution.file_record(output / "prepare.json"),
            "reference apps tested a different installation",
        )
        report["reference_apps"] = reference["apps"]
        report["prov_files"] = prepared["prov_files"]
    if not prepared["diagnostic"]:
        report["platform_artifacts"] = prepared["platform_artifacts"]
    (output / "qualification.json").write_bytes(canonical_json_bytes(report))
    print(
        json.dumps(
            {
                key: report[key]
                for key in (
                    "status",
                    "platform",
                    "versions",
                    "cases",
                    "comparisons",
                    "release_ready",
                )
            }
        )
    )


def main() -> None:
    require(
        not sys.flags.optimize, "distribution qualification requires assertions enabled"
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "reference-apps", "offline"))
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--platform", choices=context_platforms.platforms())
    parser.add_argument("--runtime", choices=RUNTIMES, default="current")
    parser.add_argument("--uv", default="uv")
    parser.add_argument("--npm", default="npm")
    parser.add_argument("--node-test-dependency-manifest", type=Path)
    parser.add_argument("--stalled-worker", type=Path)
    parser.add_argument("--allow-diagnostic", action="store_true")
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args()
    reject_evidence_directory(args.evidence_dir, "installed distribution qualification")
    if args.phase == "prepare":
        require(
            args.candidate is not None and args.platform is not None,
            "preparation requires a candidate and platform",
        )
        prepare(args)
    elif args.phase == "reference-apps":
        output = args.output.absolute()
        key = load_json(output / "prepare.json")["platform"]
        require(
            key.startswith("darwin-") and host_matches(key),
            "standalone reference phase requires the prepared macOS host",
        )
        offline_reference_apps(
            output, network_policy(output, key, broker_loopback=True)
        )
    else:
        offline(args)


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
        raise SystemExit(f"installed qualification failed: {error}") from error
