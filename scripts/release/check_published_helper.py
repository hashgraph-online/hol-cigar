#!/usr/bin/env python3
"""Fail when hol-cigar-windows-ipc changed but its version is already published.

Repository builds use the helper through its path, so they pass even when the
crates.io copy of the same version lacks a function that hol-cigar calls.
"""

from __future__ import annotations

import argparse
import io
import sys
import tarfile
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

from release_lib import ReleaseError, reject_evidence_directory

ROOT = Path(__file__).resolve().parents[2]
CRATE = "hol-cigar-windows-ipc"
MAX_BYTES = 4 * 1024 * 1024


def published_sources(archive: bytes, prefix: str) -> dict[str, bytes]:
    sources: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        for member in package:
            if member.isfile() and member.name.startswith(f"{prefix}/src/"):
                stream = package.extractfile(member)
                assert stream is not None
                sources[member.name.removeprefix(f"{prefix}/")] = stream.read(MAX_BYTES)
    return sources


def local_sources(crate: Path) -> dict[str, bytes]:
    return {
        path.relative_to(crate).as_posix(): path.read_bytes()
        for path in sorted((crate / "src").rglob("*"))
        if path.is_file()
    }


def changed(local: dict[str, bytes], published: dict[str, bytes]) -> list[str]:
    return sorted(
        name
        for name in local.keys() | published.keys()
        if local.get(name) != published.get(name)
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        help="reserved; this check does not emit release evidence",
    )
    try:
        reject_evidence_directory(
            parser.parse_args().evidence_dir, "published helper check"
        )
    except ReleaseError as error:
        print(f"published helper check: {error}", file=sys.stderr)
        return 1
    crate = ROOT / "crates/cigar-windows-ipc"
    version = tomllib.loads((crate / "Cargo.toml").read_text())["package"]["version"]
    url = f"https://static.crates.io/crates/{CRATE}/{CRATE}-{version}.crate"
    request = urllib.request.Request(url, headers={"User-Agent": "hol-cigar-ci"})
    try:
        # The scheme and host are fixed; only the version from our manifest varies.
        with urllib.request.urlopen(request, timeout=30) as response:  # fmt: skip # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            archive = response.read(MAX_BYTES)
    except urllib.error.HTTPError as error:
        # The static host answers 403 or 404 for a version that does not exist.
        if error.code in {403, 404}:
            print(f"{CRATE} {version} is not published yet")
            return 0
        raise
    names = changed(
        local_sources(crate), published_sources(archive, f"{CRATE}-{version}")
    )
    if names:
        print(
            f"{CRATE} {version} is already on crates.io with different source; "
            f"raise its version. Changed: {', '.join(names)}",
            file=sys.stderr,
        )
        return 1
    print(f"{CRATE} {version} matches the published source")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
