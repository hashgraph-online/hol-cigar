"""SDK-free bounded complete inventory reader. Content identity grants no authority."""
from __future__ import annotations

import hashlib
import json
import math
import os
import posixpath
import stat
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

MAX_MANIFEST = 32 * 1024**2
MAX_ROW = 16 * 1024
MAX_MEMBERS = 65536
MAX_RUNTIME_FILE = 512 * 1024**2
MAX_FILE = 128 * 1024**2
MAX_TOTAL = 64 * 1024**3
CHUNK = 1024**2


def require(value: Any, code: str) -> None:
    if not value:
        raise ValueError(code)


def canonical(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def closed(value: Any, keys: set[str]) -> dict[str, Any]:
    require(type(value) is dict and set(value) == keys, "ClosedInventorySchema")
    return dict(value)


def digest(value: Any) -> str:
    require(type(value) is str and len(value) == 64 and all(char in "0123456789abcdef" for char in value), "InventoryDigest")
    return str(value)


def integer(value: Any, low: int, high: int) -> int:
    require(type(value) is int and low <= value <= high, "InventoryInteger")
    return int(value)


def path_name(value: Any) -> str:
    require(type(value) is str and 0 < len(value) <= 4096 and all(32 <= ord(char) < 127 for char in value), "InventoryPath")
    require(not value.startswith("/") and all(part not in ("", ".", "..") for part in value.split("/")), "InventoryTraversal")
    return str(value)


def identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def open_root(root: Path) -> int:
    require(root.is_absolute() and root.resolve(strict=True) == root and not root.is_symlink(), "CanonicalInventoryRoot")
    return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def open_relative(root_fd: int, relative: str) -> int:
    parts = path_name(relative).split("/")
    parent = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = following
        return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)


def deadline(end: float) -> None:
    require(time.monotonic() < end, "InventoryDeadline")


def file_hash(fd: int, maximum: int, end: float) -> tuple[int, str]:
    before = os.fstat(fd)
    require(stat.S_ISREG(before.st_mode) and before.st_size <= maximum, "InventoryFileBound")
    hashed, count = hashlib.sha256(), 0
    while True:
        deadline(end)
        body = os.read(fd, CHUNK)
        if not body:
            break
        count += len(body)
        require(count <= maximum, "InventoryFileBound")
        hashed.update(body)
    require(count == before.st_size and identity(before) == identity(os.fstat(fd)), "InventoryReadDrift")
    return count, hashed.hexdigest()


def bounded_names(stream: Iterable[os.DirEntry[str]], remaining: int) -> list[str]:
    """Bound materialization while iterating, before sorting any actual names."""
    integer(remaining, 0, MAX_MEMBERS)
    names: list[str] = []
    for entry in stream:
        require(len(names) < remaining, "InventoryMemberBound")
        names.append(path_name(entry.name))
    return sorted(names)


def snapshot(root_fd: int, end: float) -> dict[str, tuple[tuple[int, ...], str | None]]:
    output: dict[str, tuple[tuple[int, ...], str | None]] = {}
    def visit(directory_fd: int, prefix: str, pending_siblings: int = 0) -> None:
        require(prefix.count("/") <= 64, "InventoryDirectoryDepth")
        before = identity(os.fstat(directory_fd))
        with os.scandir(directory_fd) as stream:
            names = bounded_names(stream, MAX_MEMBERS - len(output) - pending_siblings)
        for index, name in enumerate(names):
            deadline(end)
            relative = path_name(prefix + name)
            info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode), "InventorySpecial")
            target = os.readlink(name, dir_fd=directory_fd) if stat.S_ISLNK(info.st_mode) else None
            output[relative] = (identity(info), target)
            require(len(output) <= MAX_MEMBERS, "InventoryMemberBound")
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd)
                try:
                    require(identity(os.fstat(child)) == identity(info), "InventoryDirectoryDrift")
                    visit(child, relative + "/", pending_siblings + len(names) - index - 1)
                finally:
                    os.close(child)
        require(identity(os.fstat(directory_fd)) == before, "InventoryDirectoryDrift")
    visit(root_fd, "")
    return output


def resolved_link(root: Path, name: str, rows: dict[str, dict[str, Any]]) -> str:
    current = name
    seen: set[str] = set()
    for _ in range(32):
        parts = current.split("/")
        changed = False
        for index in range(len(parts)):
            prefix = "/".join(parts[:index + 1])
            require(prefix in rows, "InventoryLinkDangling")
            item = rows[prefix]
            if item["kind"] == "symlink":
                require(prefix not in seen, "InventoryLinkCycle")
                seen.add(prefix)
                target = item["target"]
                require(type(target) is str and 0 < len(target) <= 4096 and all(32 <= ord(char) < 127 for char in target), "InventoryLinkText")
                if target.startswith("/"):
                    require(target.startswith(str(root) + "/"), "InventoryLinkEscape")
                    target = target[len(str(root)) + 1:]
                else:
                    target = posixpath.join(posixpath.dirname(prefix), target)
                current = path_name(posixpath.normpath(posixpath.join(target, *parts[index + 1:])))
                changed = True
                break
            require(index == len(parts) - 1 or item["kind"] == "directory", "InventoryLinkIntermediate")
        if not changed:
            return current
    raise ValueError("InventoryLinkCycle")


def parse_manifest(path: Path, pin: dict[str, Any], end: float) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    closed(pin, {"path", "bytes", "sha256", "profile"})
    require(pin["profile"] == "cigar.provider-inventory-profile.v1" and str(path) == pin["path"], "InventoryProfile")
    require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), "CanonicalManifestPath")
    integer(pin["bytes"], 1, MAX_MANIFEST)
    digest(pin["sha256"])
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    rows: dict[str, dict[str, Any]] = {}
    hashed, size, previous = hashlib.sha256(), 0, ""
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == pin["bytes"], "InventoryManifestBound")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            header: dict[str, Any] | None = None
            while True:
                raw = stream.readline(MAX_ROW + 1)
                if not raw:
                    break
                deadline(end)
                size += len(raw)
                require(len(raw) <= MAX_ROW and size <= MAX_MANIFEST and raw.endswith(b"\n"), "InventoryRowBound")
                hashed.update(raw)
                value = json.loads(raw)
                require(canonical(value) == raw, "CanonicalInventoryEncoding")
                if header is None:
                    header = closed(value, {"schema", "category", "root", "members", "content_bytes", "origin"})
                    require(header["schema"] == pin["profile"] and header["category"] in ("runtime", "sdk", "helpers", "compiler", "archive"), "InventoryHeader")
                    integer(header["members"], 1, MAX_MEMBERS)
                    integer(header["content_bytes"], 0, MAX_TOTAL)
                    closed(header["origin"], {"kind", "evidence_sha256"})
                    require(header["origin"]["kind"] in ("synthetic-fixture", "local-candidate-build", "signed-published-014", "public-runtime"), "InventoryOrigin")
                    digest(header["origin"]["evidence_sha256"])
                    require(type(header["root"]) is str and Path(header["root"]).is_absolute(), "InventoryRoot")
                    continue
                require(type(value) is dict and value.get("kind") in ("file", "directory", "symlink"), "InventoryKind")
                extra = {"bytes", "sha256"} if value["kind"] == "file" else ({"target", "resolved_target"} if value["kind"] == "symlink" else set())
                item = closed(value, {"path", "kind", "mode"} | extra)
                name = path_name(item["path"])
                require(name > previous and name not in rows, "InventoryOrderOrDuplicate")
                previous = name
                integer(item["mode"], 0, 0o777)
                if item["kind"] == "file":
                    integer(item["bytes"], 0, MAX_RUNTIME_FILE if header["category"] in ("runtime", "compiler") else MAX_FILE)
                    digest(item["sha256"])
                if item["kind"] == "symlink":
                    path_name(item["resolved_target"])
                rows[name] = item
                require(len(rows) <= MAX_MEMBERS, "InventoryMemberBound")
        require(header is not None and len(rows) == header["members"], "InventoryMemberCount")
        require(size == pin["bytes"] and hashed.hexdigest() == pin["sha256"], "InventoryManifestPin")
        require(identity(before) == identity(os.fstat(fd)), "InventoryManifestDrift")
        require(path.resolve(strict=True) == path and not path.is_symlink() and identity(path.stat()) == identity(before), "InventoryManifestDrift")
        assert header is not None
        return header, rows
    finally:
        os.close(fd)


def verify_inventory(pin: dict[str, Any], *, timeout_seconds: int = 30,
                     original_deadline: float | None = None) -> dict[str, Any]:
    require(sys.platform in ("darwin", "linux"), "InventoryPlatformUnsupported")
    closed(pin, {"path", "bytes", "sha256", "profile"})
    integer(timeout_seconds, 1, 120)
    started = time.monotonic_ns()
    end = time.monotonic() + timeout_seconds
    if original_deadline is not None:
        require(type(original_deadline) in (int, float) and math.isfinite(original_deadline)
                and 0 < original_deadline <= end, "OriginalInventoryDeadline")
        end = original_deadline
    deadline(end)
    header, rows = parse_manifest(Path(pin["path"]), pin, end)
    root = Path(header["root"])
    fd = open_root(root)
    total, files = 0, 0
    try:
        before_root = identity(os.fstat(fd))
        before = snapshot(fd, end)
        require(set(before) == set(rows), "InventoryMembershipDrift")
        for name, item in rows.items():
            info, target = before[name]
            mode = info[2]
            actual_kind = "file" if stat.S_ISREG(mode) else ("directory" if stat.S_ISDIR(mode) else "symlink")
            require(actual_kind == item["kind"] and stat.S_IMODE(mode) == item["mode"], "InventoryTypeOrModeDrift")
            if actual_kind == "file":
                file_fd = open_relative(fd, name)
                try:
                    require(identity(os.fstat(file_fd)) == info, "InventoryReadDrift")
                    count, checksum = file_hash(file_fd, MAX_RUNTIME_FILE if header["category"] in ("runtime", "compiler") else MAX_FILE, end)
                finally:
                    os.close(file_fd)
                require(count == item["bytes"] and checksum == item["sha256"], "InventoryContentDrift")
                total += count
                files += 1
                require(total <= MAX_TOTAL, "InventoryAggregateBound")
            elif actual_kind == "symlink":
                require(target == item["target"] and resolved_link(root, name, rows) == item["resolved_target"], "InventoryLinkDrift")
        require(total == header["content_bytes"], "InventoryContentCount")
        require(before == snapshot(fd, end) and before_root == identity(os.fstat(fd)), "InventoryMembershipReadDrift")
        require(root.resolve(strict=True) == root and identity(root.stat()) == before_root, "InventoryRootDrift")
        return {"schema": "cigar.provider-inventory-observation.v1", "manifest_sha256": pin["sha256"], "root": str(root),
                "category": header["category"], "origin": header["origin"], "members": len(rows), "files": files,
                "hashed_bytes": total, "started_ns": str(started), "finished_ns": str(time.monotonic_ns()), "acceptance_enabled": False}
    finally:
        os.close(fd)


def main() -> None:
    raw = sys.stdin.buffer.read(65537)
    require(len(raw) <= 65536, "InventoryRequestBound")
    request = json.loads(raw)
    closed(request, {"schema", "inventory", "timeout_seconds"})
    require(request["schema"] == "cigar.provider-inventory-request.v1" and canonical(request) == raw, "InventoryRequestProfile")
    sys.stdout.buffer.write(canonical(verify_inventory(request["inventory"], timeout_seconds=request["timeout_seconds"])))


if __name__ == "__main__":
    main()
