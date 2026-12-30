#!/usr/bin/env python3
"""Replay an attestation-verified SDK release corpus through both releases and both SDKs."""

import argparse
from collections import Counter
from email.parser import BytesParser
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tomllib
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / "scripts/release"
sys.path.insert(0, str(RELEASE))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def consume(output, name, command, cwd, **options):
    path = output / (name + ".json")
    with path.open("xb") as stream:
        subprocess.run(
            command, stdout=stream, cwd=cwd, check=True, timeout=600, **options
        )
    return json.loads(path.read_bytes())


def build_node_candidate(output, commit, env):
    # A separate package per run keeps ignored dist files and simultaneous cohorts out of the build.
    workspace = output / "node-build"
    source = subprocess.check_output(
        ["git", "archive", "--format=tar", commit, "sdk/typescript"], cwd=ROOT
    )
    workspace.mkdir(mode=0o700)
    with tarfile.open(fileobj=BytesIO(source)) as archive:
        for member in archive:
            parts = member.name.split("/")
            check(all(part not in ("", ".", "..") and "\\" not in part for part in parts),
                  "Invalid SDK archive path")
            check(parts[:2] == ["sdk", "typescript"] or (member.isdir() and parts == ["sdk"]),
                  "Unexpected SDK archive member")
            destination = workspace.joinpath(*parts)
            if member.isdir():
                destination.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            check(member.isfile(), "Only regular SDK files are allowed")
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.extractfile(member) as reader, destination.open("xb") as writer:
                shutil.copyfileobj(reader, writer)
    project = workspace / "sdk/typescript"
    # pnpm's locked compiler shims resolve the workspace store using relative paths.
    for location in (Path("node_modules"), Path("sdk/typescript/node_modules")):
        (workspace / location).symlink_to(
            (ROOT / location).resolve(strict=True), target_is_directory=True
        )
    pnpm = shutil.which("pnpm", path=env["PATH"])
    check(pnpm, "Put the workspace-pinned pnpm on PATH")
    version = subprocess.check_output(
        [pnpm, "--version"], cwd=project, env=env, text=True
    ).strip()
    package = json.loads((project / "package.json").read_bytes())
    check(
        f"pnpm@{version}" == package["packageManager"],
        "Wrong pnpm version for candidate build",
    )
    subprocess.run(
        [pnpm, "run", "build"], cwd=project, env=env, check=True, timeout=300
    )
    files = {
        path.relative_to(project).as_posix(): sha(path.read_bytes())
        for path in sorted((project / "dist").rglob("*"))
        if path.is_file()
    }
    (output / "node-dist-sha256.json").write_text(json.dumps(files, indent=2) + "\n")
    return project


def main():
    from context_sdk_cases import build_cases

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signed-release", type=Path, required=True)
    parser.add_argument(
        "--manifest-sha256", required=True, help="Digest from the verified attestation"
    )
    parser.add_argument(
        "--baseline-python",
        type=Path,
        required=True,
        help="Interpreter with the signed wheel installed",
    )
    parser.add_argument(
        "--baseline-node-project",
        type=Path,
        required=True,
        help="Project with the signed npm package installed",
    )
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--candidate-worker", type=Path, required=True)
    parser.add_argument(
        "--platform",
        required=True,
        help="Installed platform cell in the signed distribution",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    check(not git("status", "--porcelain"), "Run against a clean committed candidate")
    commit = git("rev-parse", "HEAD")
    check(
        sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14),
        "Use CPython 3.14",
    )
    check(not sys.flags.optimize, "SDK consumer assertions must be enabled")
    worker = args.candidate_worker.resolve(strict=True)
    dist = args.signed_release.resolve(strict=True)
    manifest_data = (dist / "release-manifest.json").read_bytes()
    check(sha(manifest_data) == args.manifest_sha256, "Signed manifest digest differs")
    manifest = json.loads(manifest_data)
    subprocess.run(
        ["git", "merge-base", "--is-ancestor", manifest["source_commit"], commit],
        cwd=ROOT,
        check=True,
    )
    payloads = {p["file"]: p["sha256"] for p in manifest["payloads"]}

    def payload(name):
        path = dist / name
        check(
            sha(path.read_bytes()) == payloads[name], f"Signed payload differs: {name}"
        )
        return path

    inventory = json.loads((ROOT / "sdk/native-platforms.v1.json").read_bytes())
    targets = {p["id"]: p for p in inventory["platforms"]}
    check(set(targets) == set(manifest["platforms"]), "Supported platform set changed")
    native = targets[args.platform]
    version = manifest["release"]
    wheel = payload(f"hol_cigar-{version}-py3-none-{native['wheel_tag']}.whl")
    npm = payload(f"hol-org-cigar-{version}.tgz")
    evidence = payload("qualification-evidence.tar.gz")
    prefix = f"installed/{args.platform}/current/"
    with tarfile.open(evidence) as archive:
        cases = json.load(archive.extractfile(prefix + "cases.json"))
        expected = json.load(
            archive.extractfile(prefix + "offline/logs/wheel-offline-oracle.stdout")
        )["results"]
        node_expected = json.load(
            archive.extractfile(prefix + "offline/logs/npm-offline-oracle.stdout")
        )["results"]
    check(
        cases == build_cases(ROOT) and len(expected) == len(cases) == 172,
        "Release corpus changed",
    )
    check(expected == node_expected, "Signed SDK observations disagree")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    cases_path = output / "cases.json"
    cases_path.write_text(json.dumps(cases, ensure_ascii=False) + "\n")
    python = str(args.baseline_python.absolute())  # Keep the venv entry point.
    node = str(args.node.resolve(strict=True))
    baseline_project = args.baseline_node_project.resolve(strict=True)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONOPTIMIZE", None)
    env["PATH"] = str(Path(node).parent) + os.pathsep + env.get("PATH", os.defpath)
    subprocess.run(
        [
            node,
            "--input-type=module",
            "-e",
            "import {assertMinimumNode} from './tests/native-install-guards.mjs'; assertMinimumNode(process.versions.node)",
        ],
        cwd=ROOT / "sdk/typescript",
        env=env,
        check=True,
    )
    candidate_project = build_node_candidate(output, commit, env)
    python_probe = str(RELEASE / "context_sdk_consumer.py")
    node_probe = (RELEASE / "context-sdk-consumer.mjs").read_bytes()

    baseline_py = consume(
        output,
        "python-0.14.2",
        [python, "-B", python_probe, cases_path],
        output,
        env=env,
    )
    baseline_js = consume(
        output,
        "node-0.14.2",
        [node, "--input-type=module", "-", cases_path],
        baseline_project,
        input=node_probe,
        env=env,
    )
    candidate_py = consume(
        output,
        "python-0.15.0",
        [sys.executable, "-B", python_probe, cases_path, worker],
        output,
        env=env,
    )
    candidate_js = consume(
        output,
        "node-0.15.0",
        [node, "--input-type=module", "-", cases_path, worker],
        candidate_project,
        input=node_probe,
        env=env,
    )
    baseline_module = Path(baseline_py["module"]).resolve().parent
    check(
        Path(candidate_py["module"]).resolve().parent
        == ROOT / "sdk/python/src/cigar_sdk",
        "Wrong candidate Python SDK",
    )
    node_module = baseline_project / "node_modules/@hol-org/cigar"
    with ZipFile(wheel) as archive:
        for member in archive.namelist():
            if member.startswith("cigar_sdk/") and not member.endswith("/"):
                check(
                    (baseline_module.parent / member).read_bytes()
                    == archive.read(member),
                    f"Installed wheel file differs: {member}",
                )
        metadata = BytesParser().parsebytes(
            archive.read(f"hol_cigar-{version}.dist-info/METADATA")
        )
    with tarfile.open(npm) as archive:
        for member in archive.getmembers():
            if member.isfile():
                path = node_module / Path(member.name).relative_to("package")
                check(
                    path.read_bytes() == archive.extractfile(member).read(),
                    f"Installed npm file differs: {member.name}",
                )

    pyproject = tomllib.loads((ROOT / "sdk/python/pyproject.toml").read_text())[
        "project"
    ]
    node_package = json.loads((candidate_project / "package.json").read_bytes())
    signed_node = json.loads((node_module / "package.json").read_bytes())
    for observation, project, package in (
        (baseline_js, node_module, signed_node),
        (candidate_js, candidate_project, node_package),
    ):
        entry = project / package["exports"]["./context"]["import"]
        context = observation["context"]
        check(
            Path(context["module"]).resolve() == entry.resolve(strict=True),
            "Wrong Node context entry",
        )
        check(
            context["core_version"] == package["version"],
            "Loaded Node core differs from its package version",
        )
        check(
            context["consume_ticket"] is True,
            "Loaded Node context client lacks consumeTicket",
        )
    check(
        baseline_py["python"] == candidate_py["python"] == platform.python_version(),
        "Baseline and candidate must use the same CPython cohort",
    )
    python_spec = pyproject["requires-python"]
    node_spec = node_package["engines"]["node"]
    check(
        set(metadata["Requires-Python"].split(","))
        == set(python_spec.split(","))
        == {">=3.14", "<3.15"},
        "Python runtime policy differs",
    )
    check(
        node_spec == signed_node["engines"]["node"] == ">=24.22.1 <25",
        "Node runtime policy differs",
    )
    check(
        pyproject["version"] == node_package["version"] == "0.15.0"
        and version == "0.14.2",
        "Wrong SDK identities",
    )
    check(
        set(baseline_py["exports"]) <= set(candidate_py["exports"]),
        "Python exports lost",
    )
    check(
        set(baseline_js["exports"]) <= set(candidate_js["exports"]), "Node exports lost"
    )
    for label, value in (
        ("baseline Python", baseline_py),
        ("baseline Node", baseline_js),
        ("candidate Python", candidate_py),
        ("candidate Node", candidate_js),
    ):
        check(len(value["results"]) == len(expected), f"Incomplete results for {label}")
        for index, (actual, oracle) in enumerate(
            zip(value["results"], expected, strict=True)
        ):
            check(
                actual == oracle, f"{label} differs from signed output at case {index}"
            )

    counts = [
        row["snapshot"]["stats"]["rendered_tokens"]
        for row in expected
        if "snapshot" in row
    ]
    errors = Counter(row["error"] for row in expected if "error" in row)
    check(
        counts and errors and len(counts) + sum(errors.values()) == len(cases),
        "Incomplete outcomes",
    )
    receipt = {
        "schema": "cigar.release-branch-parity.v1",
        "status": "passed",
        "candidate_commit": commit,
        "candidate_tree": git("rev-parse", f"{commit}^{{tree}}"),
        "node_context": {
            "signed": baseline_js["context"],
            "candidate": candidate_js["context"],
        },
        "signed_commit": manifest["source_commit"],
        "signed_manifest_sha256": args.manifest_sha256,
        "signed_archive_sha256": {
            p.name: payloads[p.name] for p in (wheel, npm, evidence)
        },
        "worker_sha256": {
            "signed": sha(
                (
                    baseline_module / "_native" / args.platform / native["executable"]
                ).read_bytes()
            ),
            "candidate": sha(worker.read_bytes()),
        },
        "host": platform.platform(),
        "python": platform.python_version(),
        "node": subprocess.check_output([node, "-v"], text=True).strip(),
        "python_spec": python_spec,
        "node_spec": node_spec,
        "declared_platforms": sorted(targets),
        "executed_platform": args.platform,
        "cases_per_sdk_and_release": len(cases),
        "equal_snapshots_per_run": len(counts),
        "equal_refusals_per_run": dict(errors),
        "rendered_token_counts_in_success_order": counts,
        "oracle_results_sha256": sha(
            json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()
        ),
        "raw_sha256": {
            p.name: sha(p.read_bytes()) for p in sorted(output.glob("*.json"))
        },
    }
    (output / "parity.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(
        f"All four runs matched the signed oracle: {len(counts)} snapshots and {sum(errors.values())} refusals per run."
    )


if __name__ == "__main__":
    main()
