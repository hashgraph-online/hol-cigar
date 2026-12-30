#!/usr/bin/env python3
"""Authenticate local test-only Node inputs, or explicitly acquire them online.

This is an input-preparation phase, never an installed qualification result.
The online acquisition uses the maintained Runner's registered command contract;
local qualification owners must inject their qualified Runner/custody adapter.
"""

from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import re
import sys
import context_distribution as distribution
import qualify_context_distribution as qualification
from release_lib import ReleaseError, canonical_json_bytes, reject_evidence_directory

require = distribution.require
NAMES = (
    "@bufbuild/protobuf",
    "@opentelemetry/api",
    "@opentelemetry/core",
    "@opentelemetry/resources",
    "@opentelemetry/sdk-metrics",
    "@opentelemetry/semantic-conventions",
)


def locked_inputs(root: Path) -> tuple[bytes, list[dict]]:
    lock_path = root / "pnpm-lock.yaml"
    require(
        lock_path.is_file() and 0 <= lock_path.stat().st_size <= 16 * 1024 * 1024,
        "pnpm lock exceeds input bound",
    )
    lock = lock_path.read_bytes()
    rows = []
    for name in NAMES:
        pattern = (
            r"(?m)^  '"
            + re.escape(name)
            + r"@([^'\n]+)':\n    resolution: \{integrity: (sha512-[A-Za-z0-9+/=]+)\}"
        )
        matches = re.findall(pattern, lock.decode())
        require(len(matches) == 1, "missing or ambiguous locked Node test dependency")
        version, integrity = matches[0]
        require(
            re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?", version)
            is not None,
            "non-exact Node test version",
        )
        rows.append(dict(name=name, version=version, integrity=integrity))
    return lock, rows


def generate(
    root: Path, output: Path, *, archive_directory: Path | None, acquire: bool, npm: str
) -> Path:
    require(
        acquire != (archive_directory is not None),
        "select either explicit acquisition or an authenticated local archive directory",
    )
    lock, rows = locked_inputs(root)
    output = output.absolute()
    require(
        all(not path.is_symlink() for path in (output, *output.parents)),
        "Node input output ancestry contains symlink",
    )
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    if acquire:
        archive_directory = output / "archives"
        archive_directory.mkdir(mode=0o700)
        env = qualification.environment(output)
        for kind in ("user", "global"):
            config = output / (kind + ".npmrc")
            config.write_bytes(b"")
            config.chmod(0o600)
            env["npm_config_" + kind + "config"] = str(config)
        runner = distribution.Runner(output, env)
        runner.run(
            "node-test-inputs-pack",
            [
                *distribution.npm_command(npm),
                "pack",
                "--ignore-scripts",
                "--pack-destination",
                archive_directory,
                *[row["name"] + "@" + row["version"] for row in rows],
            ],
            cwd=output,
        )
    else:
        archive_directory = archive_directory.absolute()
    for row in rows:
        filename = (
            row["name"].lstrip("@").replace("/", "-") + "-" + row["version"] + ".tgz"
        )
        archive = archive_directory / filename
        require(
            all(not path.is_symlink() for path in (archive, *archive.parents)),
            "Node input archive ancestry contains symlink",
        )
        require(
            archive.is_file() and 0 <= archive.stat().st_size <= 16 * 1024 * 1024,
            "Node input archive exceeds bound",
        )
        row.update(path=str(archive), **distribution.file_record(archive))
    document = dict(
        schema="cigar.installed-node-test-dependencies.v1",
        source_lock_sha256=hashlib.sha256(lock).hexdigest(),
        packages=rows,
    )
    pending = output / "manifest.pending.json"
    with pending.open("xb") as stream:
        stream.write(canonical_json_bytes(document))
    # Full SHA512/package/closure validation before manifest publication.
    qualification.installed_node_test_dependencies(root, pending)
    destination = output / "manifest.json"
    os.link(pending, destination)  # exclusive publication; retain pending evidence
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--acquire", action="store_true")
    inputs.add_argument("--archive-directory", type=Path)
    parser.add_argument("--npm", default="npm")
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args()
    reject_evidence_directory(args.evidence_dir, "explicit Node test input preparation")
    print(
        generate(
            qualification.ROOT,
            args.output,
            archive_directory=args.archive_directory,
            acquire=args.acquire,
            npm=args.npm,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (ReleaseError, OSError, ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
