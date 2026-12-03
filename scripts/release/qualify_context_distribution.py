#!/usr/bin/env python3
"""Install exact distribution archives, then qualify them under an OS network policy.

Preparation may download pinned dependencies. The offline phase executes the Rust
oracle, installed wheel/sdist/npm consumers, diagnostics and complete examples.
No phase calls a model provider or uses an LLM to judge the fixture answers.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
from pathlib import Path
import platform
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
FIREWALL_GROUP = "CIGAR context distribution qualification"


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


def executable(venv: Path, name: str) -> Path:
    return (
        venv
        / ("Scripts" if os.name == "nt" else "bin")
        / (name + ".exe" if os.name == "nt" else name)
    )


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
    result["PYTHONPATH"] = ""
    result["PYTHONIOENCODING"] = "utf-8"
    result["npm_config_cache"] = str(output / "npm-cache")
    return result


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
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    runner = distribution.Runner(output, environment(output))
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
    dependency_receipts = {}
    locked = tomllib.loads((ROOT / "sdk/python/uv.lock").read_text())
    test_dependencies = [
        f"{item['name']}=={item['version']}"
        for item in locked["package"]
        if item["name"] in {"pytest", "hypothesis"}
    ]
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
                "--python",
                python,
                archive,
                *test_dependencies,
                f"protobuf=={PROTOBUF_VERSIONS[args.runtime]}",
                "--exclude-newer-package",
                "pytest=2026-09-25T16:40:00Z",
                "--exclude-newer-package",
                "protobuf=2026-09-25T16:40:00Z",
                "--exclude-newer-package",
                "hatchling=2026-09-25T16:40:00Z",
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
        if kind == "sdist":
            runner.environment["CIGAR_TEST_WORKER"] = str(worker)
        else:
            runner.environment.pop("CIGAR_TEST_WORKER", None)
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
    runner.run(
        "npm-install",
        [
            *command,
            "install",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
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
    require(
        "# fail 0" in result and "# skipped 0" in result,
        "TypeScript installed tests failed or were skipped",
    )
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


def network_policy(output: Path, platform_id: str) -> dict:
    policy = {"provider_calls": 0}
    if platform_id.startswith("darwin-"):
        policy["kind"] = "macos-sandbox-deny-network"
        addresses = ["1.1.1.1", "127.0.0.1"]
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
    parser.add_argument("phase", choices=("prepare", "offline"))
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--platform", choices=context_platforms.platforms())
    parser.add_argument("--runtime", choices=RUNTIMES, default="current")
    parser.add_argument("--uv", default="uv")
    parser.add_argument("--npm", default="npm")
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
