"""Check tracked release and auxiliary locks from the repo root, without installing code.

Offline by default. --check-advisories sends only public package coordinates
to OSV. This supplements frozen installs, native audits and workflow linting.
"""

from __future__ import annotations

import argparse
import base64
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib
from urllib.request import HTTPRedirectHandler, Request, build_opener

Coordinate = tuple[str, str, str]
CARGO_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LOCAL_GO = "github.com/CIGAR/cigar/sdk/go"


def require(condition, path):
    if not condition:
        raise ValueError(f"Missing, mutable or unsupported dependency pin in {path}")


def digest(value, size):
    return len(base64.b64decode(value, validate=True)) == size


def check_zruntime_split(packages, path):
    """Restrict the cargo-deny compatibility entry to the two known edges."""
    versions = {p["version"] for p in packages if p["name"] == "zruntime"}
    if len(versions) < 2:
        return
    consumers = {
        (p["name"], dep)
        for p in packages
        for dep in p.get("dependencies", [])
        if dep == "zruntime" or dep.startswith("zruntime ")
    }
    if versions != {"0.2.5", "0.3.0"} or consumers != {
        ("secret-service", "zruntime 0.2.5"),
        ("zbus", "zruntime 0.3.0"),
    }:
        raise ValueError(f"Unreviewed zruntime compatibility split in {path}")


def cargo(data, path):
    packages = tomllib.loads(data)["package"]
    check_zruntime_split(packages, path)
    for item in packages:
        if "source" not in item:  # Local workspace or patched path
            continue
        require(item["source"] == CARGO_REGISTRY, path)
        require(re.fullmatch("[a-f0-9]{64}", item.get("checksum", "")), path)
        yield "crates.io", item["name"], item["version"]


def python_lock(data, path):
    for item in tomllib.loads(data)["package"]:
        if item["source"] in ({"editable": "."}, {"virtual": "."}):
            continue
        require(item["source"] == {"registry": "https://pypi.org/simple"}, path)
        files = item.get("wheels", []) + ([item["sdist"]] if "sdist" in item else [])
        require(files, path)
        for artifact in files:
            require(artifact["url"].startswith("https://files.pythonhosted.org/"), path)
            require(re.fullmatch("sha256:[a-f0-9]{64}", artifact.get("hash", "")), path)
        yield "PyPI", item["name"], item["version"]


def python_manifest(data, path):
    project = tomllib.loads(data)
    # Backend builds have their own environment outside uv.lock.
    requirements = list(project.get("build-system", {}).get("requires", []))
    if not path.with_name("uv.lock").exists():
        requirements.extend(project.get("project", {}).get("dependencies", []))
    for requirement in requirements:
        name, sep, version = requirement.partition("==")
        require(sep, path)
        yield "PyPI", name, version


def go(data, path):
    modules = set()
    for row in data.splitlines():
        name, version, checksum = row.split()
        require(
            version.startswith("v")
            and checksum.startswith("h1:")
            and digest(checksum[3:], 32),
            path,
        )
        if not version.endswith("/go.mod"):
            modules.add((name, version))
            yield "Go", name, version[1:]
    manifest = path.with_name("go.mod")
    module = manifest.read_text(encoding="utf-8")
    local = f"replace {LOCAL_GO} => ../../../sdk/go"
    for line in module.splitlines():
        row = line.partition("//")[0].strip()
        if row.startswith("replace"):
            require(
                row == local
                and manifest == Path("demos/sdk-clients/go-workflow/go.mod"),
                manifest,
            )
        fields = row.removeprefix("require ").split()
        if len(fields) == 2 and fields[1].startswith("v"):
            if fields == [LOCAL_GO, "v0.0.0"] and local in module.splitlines():
                continue
            require(tuple(fields) in modules, manifest)


def pnpm(data, path):
    # Accept only the repository's generated v9 package block format.
    require(data.startswith("lockfileVersion: '9.0'"), path)
    require(data.count("\npackages:\n") == data.count("\nsnapshots:\n") == 1, path)
    body = data.split("\npackages:\n")[1].split("\nsnapshots:\n")[0]
    blocks = re.split(r"^  (?=\S)", body, flags=re.M)
    require(len(blocks) > 1 and not blocks[0].strip(), path)
    for block in blocks[1:]:
        header = block.splitlines()[0]
        require(header.endswith(":"), path)
        name, version = header[:-1].strip("'").rsplit("@", 1)
        hashes = re.findall(
            r"^    resolution: \{integrity: sha512-([A-Za-z0-9+/=]+)\}$", block, re.M
        )
        require(
            len(hashes) == block.count("resolution:") == 1 and digest(hashes[0], 64),
            path,
        )
        yield "npm", name, version


def action_pins(data, path):
    count = 0
    for row in data.splitlines():
        match = re.match(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", row)
        if match:
            ref = match[1].strip("\"'")
            if not ref.startswith("./"):
                require(re.fullmatch(r"[\w./-]+@[a-f0-9]{40}", ref), path)
                count += 1
    return count


def inventory(paths):
    packages = defaultdict(set)
    actions = locks = 0
    parsers = {
        "Cargo.lock": cargo,
        "uv.lock": python_lock,
        "go.sum": go,
        "pnpm-lock.yaml": pnpm,
        "pyproject.toml": python_manifest,
    }
    for path in sorted(paths):
        if path.name == "go.mod":
            require(path.with_name("go.sum") in paths, path)
        if path.name in parsers:
            require(path.is_file() and not path.is_symlink(), path)
            data = path.read_bytes()
            if path.name != "pyproject.toml":
                print("Inventory:", path, hashlib.sha256(data).hexdigest())
                locks += 1
            for eco, name, version in parsers[path.name](data.decode(), path):
                require(re.fullmatch(r"[\w@./+-]+", name, re.ASCII), path)
                require(re.fullmatch(r"[0-9][\w.+-]*", version, re.ASCII), path)
                packages[eco, name, version].add(str(path))
        elif path.suffix in (".yml", ".yaml") and path.parts[:2] in (
            (".github", "workflows"),
            (".github", "actions"),
        ):
            actions += action_pins(path.read_text(encoding="utf-8"), path)
    for path in sorted(paths):
        if path.name != "package.json":
            continue
        manifest = json.loads(path.read_bytes())
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, version in manifest.get(section, {}).items():
                require(("npm", name, version) in packages, path)
        manager, version = manifest["packageManager"].split("@")
        require(manager == "pnpm" and re.fullmatch(r"\d+\.\d+\.\d+", version), path)
        packages["npm", manager, version].add(str(path))
    counts = Counter(key[0] for key in packages)
    require(set(counts) == {"crates.io", "Go", "PyPI", "npm"} and actions, "repository")
    print("Lockfiles:", locks, "Action pins:", actions)
    print("Distinct package versions:", dict(counts), len(packages))
    return packages


class NoRedirect(HTTPRedirectHandler):
    """Only OSV may receive the batch of dependency names."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def query(batch):
    payload = {
        "queries": [
            {"package": {"ecosystem": eco, "name": name}, "version": version}
            for eco, name, version in batch
        ]
    }
    request = Request(
        "https://api.osv.dev/v1/querybatch",
        json.dumps(payload).encode("utf-8"),
        {"Content-Type": "application/json"},
    )
    with build_opener(NoRedirect).open(request, timeout=60) as response:
        if response.status != 200:
            raise RuntimeError(f"OSV lookup failed with HTTP {response.status}")
        return json.load(response)["results"]


def check_advisories(packages):
    keys = sorted(packages)
    findings = 0
    for start in range(0, len(keys), 100):
        batch = keys[start : start + 100]
        for key, result in zip(batch, query(batch), strict=True):
            if not isinstance(result, dict) or set(result) - {"vulns"}:
                raise ValueError("Incomplete OSV result")
            matches = result.get("vulns", [])
            if not isinstance(matches, list):
                raise ValueError("Invalid OSV result")
            if matches:
                ids = sorted(match["id"] for match in matches)
                print("Advisory:", json.dumps([key, sorted(packages[key]), ids]))
                findings += 1
    print("OSV checked:", len(keys), "with findings:", findings)
    if findings:
        raise ValueError("Review the affected locked dependencies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-advisories", action="store_true")
    args = parser.parse_args()
    tracked = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
    packages = inventory({Path(name) for name in tracked if name})
    if args.check_advisories:
        check_advisories(packages)


if __name__ == "__main__":
    main()
