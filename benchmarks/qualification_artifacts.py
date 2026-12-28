"""Read-only distribution joins for endurance, storage and telemetry evidence.

The expected distribution descriptor is supplied independently of the runs.
No SDK, producer or exporter code is loaded here.
"""

import hashlib
import json
import re
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from endurance_clock_evidence import decode, require

MIB = 1024**2
WINDOWS = "x86_64-pc-windows-msvc"
DARWIN = "aarch64-apple-darwin"
PLATFORMS = {WINDOWS: ("win32-x64", "win_amd64"), DARWIN: ("darwin-arm64", "macosx_11_0_arm64")}


def digest(path, limit=512 * MIB):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= limit and path.resolve(strict=True) == path,
            "noncanonical or unbounded evidence")
    with path.open("rb") as stream:
        value = hashlib.file_digest(stream, "sha256").hexdigest()
    after = path.lstat()
    require((before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "evidence changed")
    return value


def read(path, limit=4 * MIB):
    path = Path(path)
    checksum = digest(path, limit)
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == checksum, "evidence read changed")
    return decode(raw)


def inventory_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def archive_inventory(path, runtime):
    files = {}
    seen = set()
    total = 0

    def check(relative, size, stream):
        nonlocal total
        parts = PurePosixPath(relative)
        total += size
        require(parts.parts and not parts.is_absolute() and ".." not in parts.parts and ":" not in relative
                and "\\" not in relative and parts.as_posix() == relative and relative.casefold() not in seen
                and size <= 64 * MIB and total <= 512 * MIB and len(files) < 2048, "unsafe distribution member")
        seen.add(relative.casefold())
        with stream:
            body = stream.read(size + 1)
        require(len(body) == size, "short archive member")
        files[relative] = hashlib.sha256(body).hexdigest()

    if runtime == "python":
        with zipfile.ZipFile(path) as wheel:
            for entry in wheel.infolist():
                if entry.filename.startswith("cigar_sdk/") and not entry.is_dir():
                    require(not stat.S_ISLNK(entry.external_attr >> 16), "linked wheel member")
                    check(entry.filename[10:], entry.file_size, wheel.open(entry))
    else:
        with tarfile.open(path, "r:gz") as npm:
            for entry in npm:
                if not entry.isdir():
                    require(entry.isfile() and entry.name.startswith("package/"), "invalid npm member")
                    check(entry.name[8:], entry.size, npm.extractfile(entry))
    require(bool(files), "empty package")
    return files


def distribution(candidate, candidate_sha256, commit, target, archives, roots=None):
    require(digest(candidate) == candidate_sha256, "unexpected candidate descriptor")
    record = read(candidate)
    platform, tag = PLATFORMS[target]
    native = record["workers"][platform]
    source = record["source_binding"]
    require(record["schema"] == "cigar.context-distribution-candidate.v1" and record["release"] == "0.15.0"
            and source["clean"] is True and source["commit"] == commit and re.fullmatch("[0-9a-f]{40}", commit)
            and native["source_binding"] == source and native["status"] == "native-tested"
            and native["platform"] == platform and native["target"] == native["worker"]["target"] == target,
            "candidate commit or platform mismatch")
    worker = native["worker"]["sha256"]
    executable = "cigar-context-worker.exe" if target == WINDOWS else "cigar-context-worker"
    binding = {"candidate_sha256": candidate_sha256, "source_commit": commit, "tree": source["tree"],
               "source_archive_sha256": source["source_archive"]["sha256"], "target": target,
               "worker_sha256": worker, "archives": {}, "members_sha256": {}}
    inventories = {}
    for lang, filename, prefix in (("python", f"hol_cigar-0.15.0-py3-none-{tag}.whl", "_native"),
                                   ("node", "hol-org-cigar-0.15.0.tgz", "native")):
        archive = archives[lang]
        identity = {"sha256": digest(archive), "bytes": archive.stat().st_size}
        require(identity == record["artifacts"][filename], "wrong release archive")
        members = archive_inventory(archive, lang)
        require(members[f"{prefix}/{platform}/{executable}"] == worker, "archive worker mismatch")
        if roots is not None:
            root = roots[lang]
            require(root.resolve(strict=True) == root, "linked SDK root")
            actual = {}
            for path in root.rglob("*"):
                require(not path.is_symlink() and not path.is_junction(), "linked installed file")
                relative = path.relative_to(root)
                if path.is_file() and "__pycache__" not in relative.parts:
                    actual[relative.as_posix()] = digest(path, 64 * MIB)
            require(actual == members, "installed package differs from distribution")
        inventories[lang] = members
        binding["archives"][lang] = identity["sha256"]
        binding["members_sha256"][lang] = inventory_hash(members)
    return binding, inventories


def endurance_inputs(directory, plan_sha256, candidate, candidate_sha256, commit, *, live=False):
    require(digest(directory / "plan.json") == plan_sha256, "endurance plan changed")
    plan = read(directory / "plan.json")
    install = plan["installation"]
    roots = {lang: Path(install[lang]) for lang in ("python", "node")} if live else None
    binding, inventories = distribution(candidate, candidate_sha256, commit, plan["platform"],
                                        {"python": directory / "python.whl", "node": directory / "node.tgz"}, roots)
    platform = PLATFORMS[plan["platform"]][0]
    require(plan["sdk_commit"] == plan["worker_commit"] == commit
            and plan["archive_bindings"] == inventories
            and digest(directory / "candidate.json") == candidate_sha256
            and read(directory / "native-build.json") == read(candidate)["workers"][platform]
            and digest(directory / "worker") == binding["worker_sha256"], "endurance installation differs")
    for name, expected in plan["inputs"].items():
        require(not Path(name).is_absolute() and ".." not in Path(name).parts and ":" not in name
                and "\\" not in name and digest(directory / name) == expected, "changed frozen input")
    if live:
        require(digest(Path(install["worker"])) == binding["worker_sha256"]
                and digest(Path(plan["node_executable"])) == plan["node_executable_sha256"],
                "live executable changed")
    return plan, binding


def arguments(parser):
    parser.add_argument("--endurance", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
