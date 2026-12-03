"""Validate the existing local SDK identity and reviewed tool policy before builds."""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import re
import sys
import tomllib

from release_lib import reject_evidence_directory

ROOT = Path(__file__).resolve().parents[2]


def local_version(version: str) -> tuple[str, str]:
    """Map closed SemVer release channels to Python without accepting arbitrary suffixes."""
    matched = re.fullmatch(r"(0\.\d+\.\d+)(?:-(alpha|rc)\.([1-9]\d*))?", version)
    assert matched, "invalid local SDK version"
    base, channel, number = matched.groups()
    if channel is None:
        return base, "stable"
    return base + ("a" if channel == "alpha" else "rc") + number, channel


def validate_registry_readmes(root: Path, version: str, python_version: str) -> None:
    """Package installation instructions must select the artifact being built."""
    for name, relative, pattern, expected in (
        (
            "Python",
            "sdk/python/README.md",
            r"hol-cigar==([0-9][0-9A-Za-z.+-]*)",
            python_version,
        ),
        (
            "npm",
            "sdk/typescript/README.md",
            r"@hol-org/cigar@([0-9][0-9A-Za-z.+-]*)",
            version,
        ),
    ):
        text = (root / relative).read_text()
        assert f"## {version} local Context SDK" in text, (
            f"{name} README release identity drift"
        )
        pins = re.findall(pattern, text)
        assert pins and set(pins) == {expected}, f"{name} installation version drift"
        assert f"releases/tag/v{version}" in text, f"{name} README release link drift"


def validate(root: Path = ROOT, expected: str | None = None) -> dict:
    if sys.flags.optimize:
        raise RuntimeError("release checks require assertions enabled")
    identity = json.loads((root / "sdk/local-context-release.v1.json").read_bytes())
    version = identity["core_version"]
    assert expected is None or version == expected, "unexpected local SDK release"
    python_version, channel = local_version(version)
    assert identity["channel"] == channel, "release channel drift"
    assert identity["versions"] == {"python": python_version, "typescript": version}, (
        "SDK identity drift"
    )
    python = tomllib.loads((root / "sdk/python/pyproject.toml").read_text())
    python_lock = tomllib.loads((root / "sdk/python/uv.lock").read_text())
    assert [
        item["version"]
        for item in python_lock["package"]
        if item["name"] == "hol-cigar"
    ] == [python_version], "Python lock project version drift"
    node = json.loads((root / "sdk/typescript/package.json").read_bytes())
    cargo = tomllib.loads((root / "crates/cigar-context/Cargo.toml").read_text())
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    assert (
        node["version"] == cargo["package"]["version"] == version
        and python["project"]["version"] == python_version
    ), "package version drift"
    python_lock = tomllib.loads((root / "sdk/python/uv.lock").read_text())
    local_python = [
        item
        for item in python_lock["package"]
        if item["name"] == "hol-cigar" and item.get("source") == {"editable": "."}
    ]
    assert len(local_python) == 1 and local_python[0]["version"] == python_version, (
        "Python lock identity drift"
    )
    assert node["publishConfig"]["tag"] == (
        channel if channel in {"alpha", "rc"} else "latest"
    ), "npm tag drift"
    assert [
        item["version"] for item in lock["package"] if item["name"] == "cigar-context"
    ] == [version], "Cargo lock drift"
    for path in (
        "sdk/python/src/cigar_sdk/release.json",
        "sdk/typescript/release.json",
    ):
        release = json.loads((root / path).read_bytes())
        package_version = python_version if "/python/" in path else version
        assert (
            release["version"] == package_version
            and release["local_context_core_version"] == version
        ), path
        assert release["channel"] == channel, path
        assert release["local_context_protocol"] == identity["protocol"], path
        assert (
            release["context_abi"] == identity["context_abi"] == "cigar.context.v1"
        ), path
    tree = ast.parse((root / "sdk/python/src/cigar_sdk/local_runtime.py").read_text())
    constants = {
        node.targets[0].id: ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id.startswith("LOCAL_CONTEXT_")
    }
    assert constants["LOCAL_CONTEXT_CORE_VERSION"] == version, (
        "Python worker constant drift"
    )
    assert constants["LOCAL_CONTEXT_PROTOCOL"] == identity["protocol"], (
        "Python protocol drift"
    )
    text = (root / "sdk/typescript/src/local-runtime.ts").read_text()
    assert f'LOCAL_CONTEXT_CORE_VERSION = "{version}"' in text, (
        "Node worker constant drift"
    )
    assert f'LOCAL_CONTEXT_PROTOCOL = "{identity["protocol"]}"' in text, (
        "Node protocol drift"
    )
    assert (root / f"docs/release/context-sdk-{version}-notes.md").is_file(), (
        "missing current release notes"
    )
    validate_registry_readmes(root, version, python_version)
    policy = json.loads((root / "sdk/context-toolchain.v1.json").read_bytes())
    assert node["engines"]["node"] == policy["node"]["engines"], (
        "Node engine policy drift"
    )
    assert (
        json.loads((root / "package.json").read_bytes())["engines"]["node"]
        == policy["node"]["engines"]
    ), "workspace Node engine policy drift"
    assert policy["node"]["minimum"] == "24.22.1", "Node security floor drift"
    dev = python["dependency-groups"]["dev"]
    for name in ("pytest", "mypy", "ruff"):
        assert f"{name}=={policy['python'][name]}" in dev, f"{name} tool drift"
    assert python["build-system"]["requires"] == [
        f"hatchling=={policy['python']['hatchling']}"
    ], "build tool drift"
    minimum = policy["python"]["protobuf_minimum"]
    assert python["project"]["dependencies"] == [f"protobuf>={minimum},<8"], (
        "runtime dependency range drift"
    )
    checked = 0
    for path in (root / ".github/workflows").glob("*.yml"):
        source = path.read_text()
        for runtime in re.findall(
            r'node(?:-version)?:\s*["\']([0-9]+\.[0-9]+\.[0-9]+)["\']', source
        ):
            assert runtime in {policy["node"]["minimum"], policy["node"]["current"]}, (
                f"Node runtime pin drift: {path.name}"
            )
        for runtime in re.findall(r"node:([0-9]+\.[0-9]+\.[0-9]+)-", source):
            assert runtime in {policy["node"]["minimum"], policy["node"]["current"]}, (
                f"Node container pin drift: {path.name}"
            )
        for block in re.findall(
            r"uses: astral-sh/setup-uv@[^\n]+\n((?:[ \t]+[^\n]*\n){1,8})", source
        ):
            found = re.search(r'version:\s*["\']([^"\']+)', block)
            assert found and found.group(1) == policy["uv"], (
                f"uv tool drift: {path.name}"
            )
            checked += 1
    assert checked, "no reviewed installer pins found"
    if channel == "stable":
        for workflow, section in (
            ("context-sdk-release.yml", ""),
            ("context-registry-readback.yml", ""),
            ("publish-hol-cigar.yml", "  verify-stable-bytes:"),
            ("stage-hol-cigar-npm.yml", "  verify-stable:"),
        ):
            source = (root / ".github/workflows" / workflow).read_text()
            if section:
                assert section in source, f"missing stable gate: {workflow}"
                source = source.split(section, 1)[1]
            tags = re.findall(r"refs/tags/v([0-9]+\.[0-9]+\.[0-9]+)(?![\w.-])", source)
            assert tags and set(tags) == {version}, (
                f"stable workflow version drift: {workflow}"
            )
    for path in ("fast-ci.yml", "publish-hol-cigar.yml"):
        source = (root / ".github/workflows" / path).read_text()
        if path == "publish-hol-cigar.yml":
            source = source.split("  verify-stable-bytes:", 1)[1]
        assert re.findall(r"twine==([\d.]+)", source) == [policy["python"]["twine"]], (
            f"metadata checker drift: {path}"
        )
    container = (
        root / "scripts/release/containers/context-consumer.Dockerfile"
    ).read_text()
    assert f"ghcr.io/astral-sh/uv:{policy['uv']}@sha256:" in container, (
        "uv container drift"
    )
    return {
        "release": version,
        "protocol": identity["protocol"],
        "uv_pins": checked,
        "status": "passed",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected")
    parser.add_argument(
        "--evidence-dir", type=Path, help="inapplicable to source checks"
    )
    args = parser.parse_args()
    reject_evidence_directory(args.evidence_dir, "source version check")
    print(json.dumps(validate(expected=args.expected), sort_keys=True))
