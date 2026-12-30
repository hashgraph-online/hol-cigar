"""Build the locked, observation-only crypto helper and bind its offline CI inputs."""

import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tomllib

from release_lib import canonical_json_bytes, reject_evidence_directory, sha256_file


BENCHMARKS = Path(__file__).resolve().parents[2] / "benchmarks"
PACKAGE = BENCHMARKS / "root_local_crypto_helper"


def pin(path: Path) -> dict:
    return {
        "path": str(path),
        "bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def registry_packages(lock: Path, cache: Path) -> list[dict]:
    with lock.open("rb") as stream:
        packages = tomllib.load(stream)["package"]
    result = []
    for package in packages:
        if "source" not in package:
            continue
        if package["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError(f"Unexpected registry for {package['name']}")
        name, version = package["name"], package["version"]
        archives = list(cache.glob(f"index.crates.io-*/{name}-{version}.crate"))
        if not archives or any(
            sha256_file(archive) != package["checksum"] for archive in archives
        ):
            raise ValueError(f"Missing or changed locked crate {name}-{version}")
        result.append(
            {"name": name, "version": version, "checksum": package["checksum"]}
        )
    return result


def prepare(output: Path) -> None:
    output.mkdir(mode=0o700)
    output = output.resolve(strict=True)
    manifest, lock = PACKAGE / "Cargo.toml", PACKAGE / "Cargo.lock"
    sources = [pin(path) for path in (manifest, lock, PACKAGE / "src/main.rs")]
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    registry = output / "registry.json"
    registry.write_bytes(
        canonical_json_bytes(registry_packages(lock, cargo_home / "registry/cache"))
    )

    target = output / "target"
    command = [
        "cargo",
        "build",
        "--offline",
        "--locked",
        "--release",
        "--target-dir",
        str(target),
        "--manifest-path",
        str(manifest),
    ]
    terminal = subprocess.run(command, check=True)
    tool = output / "build-tool.json"
    tool.write_bytes(
        canonical_json_bytes(
            {
                "args": {"cmd": shlex.join(command)},
                "initial": {"exit_code": terminal.returncode},
                "updates": [],
            }
        )
    )
    runtime = pin(target / "release/cigar-benchmark-local-crypto")
    build = output / "build.json"
    build.write_bytes(
        canonical_json_bytes(
            {
                "schema": "cigar.root-native-crypto-build.v1",
                "runtime": runtime,
                "source_pins": sources,
                "registry_proof": pin(registry),
                "build_tool": pin(tool),
            }
        )
    )
    backend = {
        "schema": "cigar.root-native-ed25519-backend.v1",
        "runtime": runtime,
        "sources": [pin(BENCHMARKS / "provider_native_crypto.py"), *sources],
        "build": pin(build),
    }
    (output / "backend.json").write_bytes(canonical_json_bytes(backend))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--evidence-dir", type=Path, help="inapplicable to CI fixtures")
    args = parser.parse_args()
    reject_evidence_directory(args.evidence_dir, "benchmark crypto preparation")
    prepare(args.output)
