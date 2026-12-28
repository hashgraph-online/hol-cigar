"""Source binding for local context SDK builds; not a hermetic-build attestation."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import BinaryIO

from evidence_workspace import digest_secure_file
from release_lib import ReleaseError, canonical_json_bytes, load_json_bytes


RELEASE_CONTRACT = "sdk/local-context-release.v1.json"
SOURCE_ARCHIVE = "source.tar"

EXACT_INPUTS = (
    ".cargo/config.toml",
    ".gitattributes",
    ".github/actionlint.yaml",
    "Cargo.toml",
    "Cargo.lock",
    "pnpm-lock.yaml",
    "sdk/generate_clients.py",
    "sdk/generate_local_assets.py",
    "sdk/native-platforms.v1.json",
    "sdk/LOCAL_CONTEXT_GUIDE.md",
    "sdk/LOCAL_BROKER_GUIDE.md",
    "sdk/SELECTION_EXPLANATIONS.md",
    "sdk/SYNTAX_INGESTION.md",
    "sdk/local-context-llms.txt",
    RELEASE_CONTRACT,
    "sdk/context-toolchain.v1.json",
    "sdk/capabilities-v1.json",
    "sdk/workflow-context-session.v1.json",
    "sdk/fixtures/stalled-worker.rs",
    "sdk/fixtures/union-responses-v1.json",
    "scripts/release/context_sdk_inputs.py",
    "scripts/release/context_platforms.py",
    "scripts/release/build_context_worker.py",
    "scripts/release/context_native_sources.py",
    "scripts/release/context_distribution.py",
    "scripts/release/context_distribution_release.py",
    "scripts/release/context_feature_qualification.py",
    "scripts/release/context_release_assessment.py",
    "benchmarks/endurance_evidence.py",
    "benchmarks/endurance_clock_evidence.py",
    "benchmarks/retrieval_evidence.py",
    "benchmarks/durable_update_evidence.py",
    "benches/context-evaluation/evaluation.py",
    "docs/proposals/context-sdk-0.15.0-release-plan.md",
    "benchmarks/reference_app_evidence.py",
    "examples/context-reference-apps/node-demo.mjs",
    "benchmarks/task_outcome_evidence.py",
    "benchmarks/shared_views.py",
    "benchmarks/broker_storage.py",
    "benchmarks/broker_load.py",
    "benchmarks/broker_faults.py",
    "benchmarks/broker_soak.py",
    "benchmarks/broker_load.v1.json",
    "benchmarks/broker_endurance.py",
    "benchmarks/broker_load_actor.py",
    "benchmarks/broker_load_actor.mjs",
    "benchmarks/node_resources.mjs",
    "benchmarks/process_observer.py",
    "benchmarks/mixed_memory_resources.py",
    "benchmarks/node_sdk_resources.mjs",
    "benchmarks/qualification_artifacts.py",
    "benchmarks/qualification_replay.py",
    "benchmarks/installed_storage_faults.py",
    "benchmarks/store_state_evidence.py",
    "benchmarks/windows_endurance_replay.py",
    "benchmarks/telemetry_candidate.py",
    "benchmarks/telemetry_installed_replay.py",
    "benchmarks/telemetry_overhead.py",
    "benchmarks/telemetry_overhead_actor.py",
    "benchmarks/telemetry_overhead_actor.mjs",
    "benchmarks/telemetry_overhead_meter.py",
    "benchmarks/telemetry_overhead_meter.mjs",
    "benchmarks/telemetry_overhead_support.py",
    "benchmarks/telemetry_overhead_owner.py",
    "benchmarks/telemetry_overhead_reduce.py",
    "tools/fixtures/installed-maintenance-v1.json",
    "tools/installed_sdk_maintenance_node.mjs",
    "sdk/fixtures/reference-apps-v1.json",
    "sdk/fixtures/prov-v1.json",
    "sdk/fixtures/prov-v1-expected.json",
    "tools/installed_prov_reader.py",
    "scripts/release/context_dependency_evidence.py",
    "scripts/release/check_context_version.py",
    "scripts/release/check_python_coverage.py",
    "scripts/release/context_registry_readback.py",
    "scripts/release/qualify_context_distribution.py",
    "scripts/release/context_node_test_inputs.py",
    "scripts/release/context_sdk_cases.py",
    "scripts/release/containers/context-consumer.Dockerfile",
    "scripts/release/containers/context-python.sh",
    "scripts/release/context_sdk_consumer.py",
    "scripts/release/context-sdk-consumer.mjs",
    "scripts/release/prepare_context_sdk_rc.py",
    "scripts/release/qualify_context_sdk_rc.py",
    "scripts/release/finalize_context_sdk_rc.py",
    "scripts/release/context_sdk_handoff.py",
    "scripts/release/context_sdk_beta.py",
    "scripts/release/context_sdk_release.py",
    "docs/release/context-sdk-0.12.0-notes.md",
    "docs/release/context-sdk-0.14.0-notes.md",
    "docs/release/context-sdk-0.14.1-notes.md",
    "docs/release/context-sdk-0.14.2-notes.md",
    "docs/release/context-sdk-beta-notes.md",
    "scripts/release/release_lib.py",
    "scripts/release/evidence_workspace.py",
    ".github/workflows/context-sdk-rc.yml",
    ".github/workflows/context-sdk-beta.yml",
    ".github/workflows/context-sdk-release.yml",
    ".github/workflows/context-native.yml",
    ".github/workflows/context-distribution.yml",
    ".github/workflows/context-registry-readback.yml",
    ".github/workflows/publish-hol-cigar.yml",
    ".github/workflows/stage-hol-cigar-npm.yml",
    ".github/workflows/npm-sdk-readiness.yml",
    ".github/workflows/fast-ci.yml",
)
SOURCE_DIRECTORIES = (
    "crates/cigar-context",
    "crates/cigar-windows-ipc",
    "sdk/python",
    "sdk/typescript",
)
# The version checker requires the declared release's notes. Bind every tracked
# notes file so changing the release identity cannot leave its claims outside
# the source closure. Historical notes stay bound by EXACT_INPUTS as before.
RELEASE_NOTES_INPUTS = ("docs/release/context-sdk-*-notes.md",)
SOURCE_SUFFIXES = {
    ".tiktoken",
    ".rs",
    ".py",
    ".ts",
    ".mjs",
    ".json",
    ".toml",
    ".lock",
    ".md",
    ".typed",
    ".txt",
}


def windows_source_digest(root: Path, path: Path) -> str:
    """Bind a regular checkout input on Windows, without a POSIX-storage claim.

    Git cleanliness is checked separately at both build boundaries. Reject
    junctions/reparse points and changed file identity rather than following them.
    The private POSIX evidence workspace remains a separate, unchanged contract.
    """
    if not path.is_absolute() or not path.is_relative_to(root):
        raise ReleaseError("source input is outside the checkout")
    for current in [path, *path.parents]:
        metadata = current.lstat()
        if current.is_symlink() or getattr(metadata, "st_file_attributes", 0) & 0x400:
            raise ReleaseError("source input uses a link or reparse point")
        if current == root:
            break
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ReleaseError("source input must be a regular, unlinked file")
    if not 0 <= before.st_size <= 64 * 1024 * 1024:
        raise ReleaseError("source input exceeds byte limit")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        payload = stream.read(64 * 1024 * 1024 + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns")
    # Windows can report different ctime values through path and handle APIs.
    # Check ctime stability within each API, and file identity/mtime across both.
    for initial, other, compared in (
        (before, opened, fields),
        (opened, after, (*fields, "st_ctime_ns")),
        (before, path.lstat(), (*fields, "st_ctime_ns")),
    ):
        changed = {
            key: [getattr(initial, key), getattr(other, key)]
            for key in compared
            if getattr(initial, key) != getattr(other, key)
        }
        if changed:
            raise ReleaseError(
                f"source input changed while reading {path.relative_to(root)}: {changed}"
            )
    if len(payload) != before.st_size:
        raise ReleaseError("source input size changed while reading")
    return hashlib.sha256(payload).hexdigest()


def _git(root: Path, *arguments: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(root), *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False,
    )
    if result.returncode:
        raise ReleaseError("cannot bind SDK inputs to the Git checkout")
    return result.stdout


def committed_source(root: Path, commit: str, output: BinaryIO | None = None) -> dict:
    """Reproduce the CHECK-002 identity from Git objects, optionally retaining the tar."""
    if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        raise ReleaseError("CHECK-002 requires the full Git commit")
    if (
        _git(root, "--no-replace-objects", "cat-file", "-t", commit).strip()
        != b"commit"
    ):
        raise ReleaseError("CHECK-002 source is not a commit")
    tree = (
        _git(root, "--no-replace-objects", "rev-parse", f"{commit}^{{tree}}")
        .decode()
        .strip()
    )
    contract = _git(
        root, "--no-replace-objects", "cat-file", "blob", f"{commit}:{RELEASE_CONTRACT}"
    )
    command = [
        "git",
        "--no-replace-objects",
        "-C",
        str(root),
        "-c",
        "tar.umask=0002",
        "-c",
        "core.autocrlf=false",
        "archive",
        "--format=tar",
        commit,
    ]
    digest = hashlib.sha256()
    size = 0
    with subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE
    ) as child:
        assert child.stdout is not None
        with child.stdout as archive:
            while chunk := archive.read(1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
                if output is not None:
                    output.write(chunk)
        if child.wait() != 0 or not size:
            raise ReleaseError("cannot archive the CHECK-002 source commit")
    return {
        "commit": commit,
        "tree": tree,
        "source_archive": {
            "file": SOURCE_ARCHIVE,
            "bytes": size,
            "sha256": digest.hexdigest(),
        },
        "contract": {
            "path": RELEASE_CONTRACT,
            "sha256": hashlib.sha256(contract).hexdigest(),
        },
    }


def verify_committed_source(root: Path, binding: dict, commit: str) -> dict:
    expected = committed_source(root, commit)
    if (
        binding.get("clean") is not True
        or any(binding.get(key) != value for key, value in expected.items())
        or binding.get("files", {}).get(RELEASE_CONTRACT)
        != expected["contract"]["sha256"]
    ):
        raise ReleaseError("CHECK-002 source binding differs from the committed source")
    return expected


def capture(root: Path, *, allow_dirty: bool = False) -> dict[str, object]:
    """Bind tracked source bytes and revision without reading envs or generated trees.

    Dirty work is allowed only for explicitly requested diagnostic builds. A
    final release still needs independent clean builders and signed provenance.
    """
    root = root.resolve(strict=True)
    status = _git(root, "status", "--porcelain=v1", "--untracked-files=normal")
    if status and not allow_dirty:
        raise ReleaseError(
            "SDK release build requires a clean checkout; --allow-dirty is diagnostic only"
        )
    tracked = _git(
        root,
        "ls-files",
        "-z",
        "--",
        *EXACT_INPUTS,
        *SOURCE_DIRECTORIES,
        *RELEASE_NOTES_INPUTS,
    )
    names = sorted(name.decode("utf-8") for name in tracked.split(b"\0") if name)
    source = {}
    for name in names:
        path = Path(name)
        if name not in EXACT_INPUTS:
            if any(part.startswith(".") for part in path.parts):
                continue
            if path.suffix not in SOURCE_SUFFIXES and path.name not in {
                "LICENSE",
                "NOTICE",
            }:
                continue
        source[name] = (
            windows_source_digest(root, root / name)
            if os.name == "nt"
            else digest_secure_file(root / name).sha256
        )
    if not set(EXACT_INPUTS) <= set(source):
        raise ReleaseError("SDK source binding is missing a tracked build input")
    identity_name = RELEASE_CONTRACT
    if identity_name in source:
        # Parse exactly the identity bytes already bound above, rather than
        # choosing claims from a changed file or a version-shaped path input.
        path = root / identity_name
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
        with os.fdopen(descriptor, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ReleaseError("SDK source release identity must be a regular file")
            payload = stream.read(64 * 1024 + 1)
        if (
            len(payload) > 64 * 1024
            or hashlib.sha256(payload).hexdigest() != source[identity_name]
        ):
            raise ReleaseError("SDK release identity changed during source binding")
        identity = load_json_bytes(payload, identity_name)
        version = identity.get("core_version") if type(identity) is dict else None
        if (
            type(version) is not str
            or len(version) > 64
            or re.fullmatch(r"0\.\d+\.\d+(?:-alpha\.[1-9]\d*)?", version) is None
        ):
            raise ReleaseError("invalid local SDK source release identity")
        if f"docs/release/context-sdk-{version}-notes.md" not in source:
            raise ReleaseError(
                "SDK source binding is missing the declared release notes"
            )
    commit = _git(root, "rev-parse", "HEAD").decode().strip()
    epoch = int(_git(root, "show", "-s", "--format=%ct", commit).decode().strip())
    if not 0 <= epoch <= 253_402_300_799:
        raise ReleaseError("invalid source commit timestamp")
    revision = {"commit": commit}
    if not status and identity_name in source:
        revision = committed_source(root, commit)
        if revision["contract"]["sha256"] != source[identity_name]:
            raise ReleaseError("SDK release contract differs from the committed source")
    return {
        "schema": "cigar.context-sdk-source-binding.v1",
        **revision,
        "clean": not bool(status),
        "source_date_epoch": epoch,
        "files": source,
        "sha256": hashlib.sha256(canonical_json_bytes(source)).hexdigest(),
        "limitation": "Source-byte binding only; not proof of hermetic or independent compilation.",
    }


def require_unchanged(
    root: Path, initial: dict[str, object], *, allow_dirty: bool = False
) -> None:
    if capture(root, allow_dirty=allow_dirty) != initial:
        raise ReleaseError(
            "SDK source changed during build; discard this diagnostic candidate"
        )
