#!/usr/bin/env python3
"""Collect unapproved CI tool proposals, then consume independent approvals.

Collection never exports an xtask selector. Execution requires a separately
maintained repository variable; neither observed hashes nor a diagnostic receipt
are accepted as approval. The approval names the reviewed tool paths and digests
for each route and the runner family. It is not tied to one commit or one runner
image patch version: each run drafts its authority against the exact checked-out
source with the approved tools, xtask refuses any tool whose bytes differ, and the
receipt must bind that source and those tools. The underlying xtask authority and receipt contracts
remain authoritative, including their explicit non-release-eligible status.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "crates" / "xtask"))
import tool_authority as authority  # noqa: E402
from command_plane_evidence import verify_record  # noqa: E402


APPROVAL_SCHEMA = "cigar.ci-xtask-approval.v2"
PROPOSAL_SCHEMA = "cigar.ci-xtask-review-proposal.v1"
# Matrix commands attach their actual quality reports instead of the default
# command-plane raw file. Keep the paths bound to the same route as xtask.
MATRIX_REPORTS = {
    "test-compatibility": "quality/compatibility-matrix-result.v1.json",
    "test-integration": "quality/integration-matrix-result.v1.json",
    "test-e2e": "quality/e2e-matrix-result.v1.json",
    "test-security": "quality/security-matrix-result.v1.json",
    "test-offline": "quality/offline-matrix-result.v1.json",
    "test-models": "quality/models-matrix-result.v1.json",
    "test-chaos": "quality/chaos-matrix-result.v1.json",
    "test-migrations": "quality/migration-matrix-result.v1.json",
}
LANES = {
    "source-quality": (
        "format-check",
        "generate-check",
        "test-vectors",
        "lint",
        "docs-check",
    ),
    "dependency-policy": ("lint",),
    "coverage": ("test-coverage-verify",),
    "merge-matrices": tuple(MATRIX_REPORTS),
}
COMMANDS = {
    "format-check": ("fmt", "--check"),
    "generate-check": ("generate", "--check"),
    "test-vectors": ("test", "vectors"),
    "lint": ("lint",),
    "docs-check": ("docs", "--check"),
    "test-coverage-verify": ("test", "coverage", "--verify"),
    **{route: ("test", route.removeprefix("test-")) for route in MATRIX_REPORTS},
}
SELECTORS = ("CIGAR_XTASK_TOOL_INPUTS", "CIGAR_XTASK_TOOL_INPUTS_SHA256")
RUST_LAUNCHERS = (
    "cargo",
    "cargo-clippy",
    "cargo-fmt",
    "clippy-driver",
    "rustc",
    "rustdoc",
    "rustfmt",
    "rustup",
)
MACHO_MAGICS = frozenset(
    bytes.fromhex(value)
    for value in (
        "cffaedfe",
        "feedfacf",
        "cafebabe",
        "bebafeca",
        "cafebabf",
        "bfbafeca",
    )
)


def write_new(path: Path, document: Any) -> None:
    write_bytes_new(path, authority.canonical_json_bytes(document), 0o400)


def write_bytes_new(path: Path, payload: bytes, mode: int) -> None:
    private(path.parent)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def private(path: Path) -> Path:
    return Path(authority._private_directory(str(path), "CI authority workspace"))


def append_actions(path: Path, lines: list[str]) -> None:
    """Write only our fixed, single-line names/paths to an Actions command file."""
    if not path.is_absolute() or any("\n" in line or "\r" in line for line in lines):
        raise authority.ToolAuthorityError("unsafe Actions output")
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "wb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid():
            raise authority.ToolAuthorityError("unsafe Actions command file")
        stream.write(("\n".join(lines) + "\n").encode())


def prepare(arguments: argparse.Namespace) -> dict[str, Any]:
    root = arguments.root
    if not root.is_absolute() or root.parent.resolve(strict=True) != root.parent:
        raise authority.ToolAuthorityError("CI root parent must be canonical")
    authority._protected_lineage(root, "CI root")
    if ROOT == root or ROOT in root.parents:
        raise authority.ToolAuthorityError("CI root must be outside the checkout")
    root.mkdir(mode=0o700)
    private(root)
    environment = {}
    for name in sorted(authority.ENVIRONMENT):
        directory = root / name.lower()
        directory.mkdir(mode=0o700)
        environment[name] = str(private(directory))
    for directory in (
        root / "review",
        root / "go-bin",
        root / "launchers",
        root / "cargo_home" / "bin",
    ):
        directory.mkdir(mode=0o700)
    state = {"lane": arguments.lane, "environment": environment}
    write_new(root / "environment.json", state)
    # HOME is a child-authority input, never an ambient shell-variable override.
    values = [
        f"{name}={value}" for name, value in environment.items() if name != "HOME"
    ]
    values += [f"CIGAR_CI_TOOL_ROOT={root}", f"GOBIN={root / 'go-bin'}"]
    append_actions(arguments.github_env, values)
    append_actions(
        arguments.github_path, [str(root / "cargo_home" / "bin"), str(root / "go-bin")]
    )
    return {"lane": arguments.lane, "prepared": True}


def environment(root: Path, lane: str) -> dict[str, str]:
    private(root)
    document, _payload = authority._protected_document(
        root / "environment.json", "CI environment"
    )
    if set(document) != {"lane", "environment"} or document["lane"] != lane:
        raise authority.ToolAuthorityError("CI environment belongs to another lane")
    values = document["environment"]
    if not isinstance(values, dict):
        raise authority.ToolAuthorityError("CI environment is malformed")
    result = authority._parse_environment(
        [f"{name}={value}" for name, value in values.items()]
    )
    expected = {name: str(root / name.lower()) for name in authority.ENVIRONMENT}
    if result != expected:
        raise authority.ToolAuthorityError("CI environment roots were substituted")
    return result


def runner() -> dict[str, str]:
    result = {
        "image_os": os.environ.get("ImageOS", ""),
        "image_version": os.environ.get("ImageVersion", ""),
        "system": platform.system(),
        "architecture": platform.machine(),
    }
    if (
        result["system"] != "Darwin"
        or result["architecture"] != "arm64"
        or any(
            re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", value) is None
            for value in result.values()
        )
    ):
        raise authority.ToolAuthorityError(
            "CI requires an identified native macOS arm64 image"
        )
    return result


def runner_family(image: dict[str, str]) -> dict[str, str]:
    """The runner identity an approval names: image family, OS and architecture.

    Hosted runner image patch versions rotate between runs. A rotation that
    changes a reviewed tool changes its digest, which still blocks execution.
    """

    return {name: image[name] for name in ("image_os", "system", "architecture")}


def observed_payload(path: Path, *, copy_for_review: bool = False) -> bytes:
    """Read bounded, stable executable bytes without executing or approving them."""
    if not copy_for_review:
        authority._protected_lineage(path, "observed CI executable")
    descriptor = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or not 0 < before.st_size <= authority.MAX_TOOL_BYTES
            or before.st_uid not in {0, os.geteuid()}
            or (not copy_for_review and stat.S_IMODE(before.st_mode) & 0o022)
            or not before.st_mode & stat.S_IXUSR
        ):
            raise authority.ToolAuthorityError(
                "observed CI tool is not a bounded protected executable"
            )
        remaining, chunks = before.st_size, []
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise authority.ToolAuthorityError(
                    "observed CI tool changed while read"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise authority.ToolAuthorityError("observed CI tool grew while read")
        after = os.fstat(descriptor)
        named = path.lstat()
        fields = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(
            getattr(before, field) != getattr(after, field)
            or getattr(after, field) != getattr(named, field)
            for field in fields
        ):
            raise authority.ToolAuthorityError(
                "observed CI tool was replaced while read"
            )
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def stage_launchers(arguments: argparse.Namespace) -> dict[str, Any]:
    environment(arguments.root, arguments.lane)
    found = shutil.which("rustup")
    if found is None:
        raise authority.ToolAuthorityError(
            "the pinned bootstrap Rustup launcher is unavailable"
        )
    # A package-manager bootstrap path may have shared ancestors or hardlinks.
    # Reading stable bounded bytes for an unapproved copy grants no execution
    # authority: every private target must still pass the unchanged protected
    # identity checks and later independent digest approval.
    selected = Path(found).resolve(strict=True)
    payload = observed_payload(selected, copy_for_review=True)
    if payload.startswith(b"#!"):
        # Homebrew bin/* are environment scripts which exec a fixed basename.
        # Renaming that script does not rename its Rustup proxy. Its documented
        # libexec/bin sibling contains the actual multicall Mach-O executable.
        if selected.parent.name != "bin":
            raise authority.ToolAuthorityError("unknown bootstrap wrapper layout")
        selected = (selected.parent.parent / "libexec/bin/rustup").resolve(strict=True)
        payload = observed_payload(selected, copy_for_review=True)
    if payload[:4] not in MACHO_MAGICS:
        raise authority.ToolAuthorityError(
            "bootstrap launcher must be native Mach-O, not a wrapper script"
        )
    digest = hashlib.sha256(payload).hexdigest()
    directory = private(arguments.root / "launchers")
    for name in RUST_LAUNCHERS:
        target = directory / name
        write_bytes_new(target, payload, 0o500)
        authority._reviewed_tool({"path": str(target), "sha256": digest}, name)
    requires_python = any(
        "python3" in authority.ROUTE_TOOLS[route] for route in LANES[arguments.lane]
    )
    if requires_python:
        found_python = shutil.which("python3")
        if found_python is None:
            raise authority.ToolAuthorityError("pinned bootstrap Python is unavailable")
        python_payload = observed_payload(
            Path(found_python).resolve(strict=True), copy_for_review=True
        )
        if python_payload[:4] not in MACHO_MAGICS:
            raise authority.ToolAuthorityError("bootstrap Python must be native Mach-O")
        target = directory / "python3"
        write_bytes_new(target, python_payload, 0o500)
        authority._reviewed_tool(
            {"path": str(target), "sha256": hashlib.sha256(python_payload).hexdigest()},
            "python3",
        )
    append_actions(arguments.github_path, [str(directory)])
    return {
        "staged_launchers": list(RUST_LAUNCHERS),
        "approval_status": "unapproved-observation",
        "source_kind": "native-macho",
        "staged_python3": requires_python,
    }


NODE_PLUGIN = "@bufbuild/protoc-gen-es"
NODE_PLUGIN_ENTRY = "bin/protoc-gen-es"
NODE_PLUGIN_DIRECTORY = "node-tools"


def _package_name(path: Path) -> str:
    parent = path.parent
    return f"{parent.name}/{path.name}" if parent.name.startswith("@") else path.name


def stage_node_plugin(source_root: Path, tool_root: Path) -> Path:
    """Copy protoc-gen-es and its installed dependency closure out of the
    checkout into a flat node_modules under the private tool root.

    The tool authority refuses executables inside the repository, and pnpm
    links each package's dependencies beside it in the store rather than
    beneath it, so the plugin directory alone would not load. Every package
    is copied (symlinks resolved) once; two versions of one package fail.
    """
    entry = source_root / "sdk/typescript/node_modules" / NODE_PLUGIN
    try:
        start = entry.resolve(strict=True)
    except OSError as error:
        raise authority.ToolAuthorityError(
            "required CI tool cannot be located: protoc-gen-es"
        ) from error
    (tool_root / NODE_PLUGIN_DIRECTORY).mkdir(mode=0o700, exist_ok=True)
    destination = private(tool_root / NODE_PLUGIN_DIRECTORY) / "node_modules"
    if destination.exists():
        target = destination / NODE_PLUGIN / NODE_PLUGIN_ENTRY
        if not target.is_file():
            raise authority.ToolAuthorityError("staged protoc-gen-es is incomplete")
        return target
    destination.mkdir(mode=0o700)
    copied: dict[str, Path] = {}
    pending = [start]
    while pending:
        package = pending.pop()
        name = _package_name(package)
        if name in copied:
            if copied[name] != package:
                raise authority.ToolAuthorityError(
                    f"protoc-gen-es needs two versions of {name}"
                )
            continue
        copied[name] = package
        shutil.copytree(
            package,
            destination / name,
            ignore=shutil.ignore_patterns("node_modules"),
        )
        manifest = json.loads((package / "package.json").read_text("utf-8"))
        # pnpm places a package's dependencies in the node_modules folder that
        # holds the package itself.
        store = package.parent.parent if name.startswith("@") else package.parent
        for field in ("dependencies", "optionalDependencies"):
            for dependency in sorted(manifest.get(field) or {}):
                candidate = store / dependency
                if not candidate.exists() and field == "optionalDependencies":
                    continue
                try:
                    pending.append(candidate.resolve(strict=True))
                except OSError as error:
                    raise authority.ToolAuthorityError(
                        f"protoc-gen-es dependency is missing: {dependency}"
                    ) from error
    return destination / NODE_PLUGIN / NODE_PLUGIN_ENTRY


def observed_tool(name: str, tool_root: Path) -> dict[str, str]:
    if name == "protoc-gen-es":
        selected = stage_node_plugin(ROOT, tool_root)
    else:
        found = shutil.which(name)
        if found is None:
            raise authority.ToolAuthorityError(
                f"required CI tool is unavailable: {name}"
            )
        selected = Path(found)
    try:
        path = selected.resolve(strict=True)
    except OSError as error:
        raise authority.ToolAuthorityError(
            f"required CI tool cannot be located: {name}"
        ) from error
    # This is observation, not authorization. Reuse the race/ownership/size checks.
    entry = {
        "path": str(path),
        "sha256": hashlib.sha256(observed_payload(path)).hexdigest(),
    }
    return authority._reviewed_tool(entry, name)


def collect(arguments: argparse.Namespace) -> dict[str, Any]:
    values = environment(arguments.root, arguments.lane)
    source = authority.source_binding(ROOT)
    authority._validate_source(source, source)
    image = runner()
    routes = {}
    observed_authorities = {}
    review = private(arguments.root / "review")
    for command_id in LANES[arguments.lane]:
        tools = {
            name: observed_tool(name, arguments.root)
            for name in sorted(authority.ROUTE_TOOLS[command_id])
        }
        observed = {"schema_version": authority.REVIEW_SCHEMA, "tools": tools}
        tools_path = review / f"{command_id}.observed-tools.json"
        write_new(tools_path, observed)
        result = authority.draft(
            argparse.Namespace(
                command_id=command_id,
                reviewed_tools=tools_path,
                environment=[f"{name}={value}" for name, value in values.items()],
                output=review / f"{command_id}.observed-authority.json",
            )
        )
        routes[command_id] = {"reviewed_tools": observed}
        observed_authorities[command_id] = result["sha256"]
    proposal = {
        "schema_version": PROPOSAL_SCHEMA,
        "approval_status": "unapproved-observation",
        "release_eligible": False,
        "independent_review_required": True,
        "observed": {
            "source": source,
            "runner": image,
            "authority_sha256": observed_authorities,
        },
        "approval_candidate": {
            "schema_version": APPROVAL_SCHEMA,
            "lane": arguments.lane,
            "runner": runner_family(image),
            "routes": routes,
        },
    }
    if authority.source_binding(ROOT) != source:
        raise authority.ToolAuthorityError("source changed during CI collection")
    write_new(review / "proposal.json", proposal)
    return {
        "lane": arguments.lane,
        "approval_status": proposal["approval_status"],
        "routes": sorted(routes),
    }


def approval(lane: str) -> dict[str, Any]:
    payload = os.environ.get("CIGAR_CI_TOOL_APPROVAL", "").encode()
    if not 0 < len(payload) <= authority.MAX_DOCUMENT_BYTES:
        raise authority.ToolAuthorityError(
            "independent CI approval is missing or oversized"
        )
    try:
        document = authority.load_json_bytes(payload, "independent CI approval")
    except authority.ReleaseError as error:
        raise authority.ToolAuthorityError(
            "independent CI approval is not strict JSON"
        ) from error
    if not isinstance(document, dict) or set(document) != {
        "schema_version",
        "lane",
        "runner",
        "routes",
    }:
        raise authority.ToolAuthorityError("independent CI approval shape is invalid")
    if (
        document["schema_version"] != APPROVAL_SCHEMA
        or document["lane"] != lane
        or document["runner"] != runner_family(runner())
    ):
        raise authority.ToolAuthorityError(
            "independent CI approval is stale or for another lane or runner family"
        )
    routes = document["routes"]
    if not isinstance(routes, dict) or set(routes) != set(LANES[lane]):
        raise authority.ToolAuthorityError(
            "independent CI approval route inventory is not exact"
        )
    for command_id, entry in routes.items():
        if not isinstance(entry, dict) or set(entry) != {"reviewed_tools"}:
            raise authority.ToolAuthorityError(
                "independent CI approval route is malformed"
            )
        reviewed = entry["reviewed_tools"]
        if (
            not isinstance(reviewed, dict)
            or set(reviewed) != {"schema_version", "tools"}
            or reviewed["schema_version"] != authority.REVIEW_SCHEMA
        ):
            raise authority.ToolAuthorityError(
                "independent CI tool manifest is malformed"
            )
        authority._validate_tools(reviewed["tools"], authority.ROUTE_TOOLS[command_id])
    return document


def approved_authority(
    arguments: argparse.Namespace,
) -> tuple[dict[str, Any], Path, str]:
    """Draft (run) or reopen (verify) this route's authority for the exact
    checked-out source and the approved tools, and return its digest."""
    if arguments.command_id not in LANES[arguments.lane]:
        raise authority.ToolAuthorityError("command is not in this CI lane")
    values = environment(arguments.root, arguments.lane)
    reviewed = approval(arguments.lane)
    entry = reviewed["routes"][arguments.command_id]
    target = arguments.root / f"{arguments.command_id}.approved-authority.json"
    if arguments.action == "run":
        tools_path = arguments.root / f"{arguments.command_id}.approved-tools.json"
        write_new(tools_path, entry["reviewed_tools"])
        drafted = authority.draft(
            argparse.Namespace(
                command_id=arguments.command_id,
                reviewed_tools=tools_path,
                environment=[f"{name}={value}" for name, value in values.items()],
                output=target,
            )
        )
        digest = drafted["sha256"]
    else:
        _document, payload = authority._protected_document(target, "tool authority")
        digest = hashlib.sha256(payload).hexdigest()
    # Validation rereads the file, requires the current clean source and
    # rehashes every approved tool on disk.
    authority.validate(argparse.Namespace(authority=target, expected_sha256=digest))
    document, _payload = authority._protected_document(target, "tool authority")

    def pinned(tools: dict[str, Any]) -> dict[str, tuple[str, str]]:
        return {name: (tool["path"], tool["sha256"]) for name, tool in tools.items()}

    if pinned(document["tools"]) != pinned(entry["reviewed_tools"]["tools"]):
        raise authority.ToolAuthorityError(
            "tool authority differs from the independently reviewed tools"
        )
    return reviewed, target, digest


def verify(arguments: argparse.Namespace) -> dict[str, Any]:
    reviewed, target, digest = approved_authority(arguments)
    entry = reviewed["routes"][arguments.command_id]
    receipt_path = (
        arguments.evidence_dir
        / "command-plane"
        / f"{arguments.command_id}.receipt.json"
    )
    receipt, _payload = authority._protected_document(
        receipt_path, "CI command receipt"
    )
    binding = receipt.get("tool_authority")
    expected_tools = {
        name: tool["sha256"] for name, tool in entry["reviewed_tools"]["tools"].items()
    }
    if (
        not isinstance(binding, dict)
        or binding.get("command_id") != arguments.command_id
        or binding.get("review_status") != "operator-reviewed"
        or binding.get("manifest") != {"bytes": target.stat().st_size, "sha256": digest}
        or binding.get("tools") != expected_tools
        or not binding.get("executions")
    ):
        raise authority.ToolAuthorityError(
            "CI receipt lacks the independently reviewed route binding"
        )
    result = verify_record(
        root=ROOT,
        evidence_directory=arguments.evidence_dir,
        command_id=arguments.command_id,
        expected_source=authority.source_binding(ROOT),
        attachment_relative=MATRIX_REPORTS.get(arguments.command_id),
        tool_authority=binding,
    )
    write_new(
        arguments.root / "review" / f"{arguments.command_id}.verified-receipt.json",
        result,
    )
    return {
        "command_id": arguments.command_id,
        "review_status": "operator-reviewed",
        "receipt_verified": True,
        "release_eligible": False,
    }


def run(arguments: argparse.Namespace) -> dict[str, Any]:
    reviewed, target, digest = approved_authority(arguments)
    entry = reviewed["routes"][arguments.command_id]
    child_environment = dict(os.environ)
    child_environment.pop("CIGAR_CI_TOOL_APPROVAL", None)
    for selector in SELECTORS:
        child_environment.pop(selector, None)
    child_environment[SELECTORS[0]] = str(target)
    child_environment[SELECTORS[1]] = digest
    child_environment.update(environment(arguments.root, arguments.lane))
    cargo = (
        entry["reviewed_tools"]["tools"]["cargo"]["path"]
        if "cargo" in entry["reviewed_tools"]["tools"]
        else None
    )
    # Generation delegates no Cargo operations; the outer build still needs the
    # checked, pinned Rust launcher. Its identity is reviewed in source-quality.
    if cargo is None:
        cargo = reviewed["routes"]["format-check"]["reviewed_tools"]["tools"]["cargo"][
            "path"
        ]
    subprocess.run(
        [
            "cargo",
            "xtask",
            "--evidence-dir",
            str(arguments.evidence_dir),
            *COMMANDS[arguments.command_id],
        ],
        executable=cargo,
        cwd=ROOT,
        env=child_environment,
        check=True,
    )
    # Rust produces command receipts with the fixed system Python, so reopen
    # using that same producer runtime rather than silently changing the binding.
    subprocess.run(
        [
            "/usr/bin/python3",
            "-B",
            "-I",
            str(Path(__file__).resolve()),
            "verify",
            "--lane",
            arguments.lane,
            "--root",
            str(arguments.root),
            "--command-id",
            arguments.command_id,
            "--evidence-dir",
            str(arguments.evidence_dir),
        ],
        cwd=ROOT,
        check=True,
    )
    return {
        "command_id": arguments.command_id,
        "receipt_verified": True,
        "release_eligible": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("prepare", "stage-launchers", "collect", "run", "verify"):
        command = commands.add_parser(action)
        command.add_argument("--lane", required=True, choices=sorted(LANES))
        command.add_argument("--root", required=True, type=Path)
        if action == "prepare":
            command.add_argument("--github-env", required=True, type=Path)
        if action in {"prepare", "stage-launchers"}:
            command.add_argument("--github-path", required=True, type=Path)
        if action in {"run", "verify"}:
            command.add_argument(
                "--command-id", required=True, choices=sorted(COMMANDS)
            )
            command.add_argument("--evidence-dir", required=True, type=Path)
    arguments = parser.parse_args()
    result = {
        "prepare": prepare,
        "stage-launchers": stage_launchers,
        "collect": collect,
        "run": run,
        "verify": verify,
    }[arguments.action](arguments)
    print(authority.canonical_json_bytes(result).decode(), end="")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except authority.ToolAuthorityError as error:
        # Authority errors contain fixed labels/tool names, never input contents.
        print(f"CI tool authority rejected input: {error}", file=sys.stderr)
        raise SystemExit(2)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError):
        print(
            "CI tool authority failed: missing, unsafe, stale or unapproved input; no diagnostic fallback",
            file=sys.stderr,
        )
        raise SystemExit(2)
