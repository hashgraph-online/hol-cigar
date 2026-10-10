"""Public closed-store checkpoint; genuine authority stays in the actor RAM.

This owned-fixture exchange does not authenticate a compactor or confer SDK
authority. The controller separately verifies the signed native copy before
publishing the resume descriptor. Legacy restore actors do not use this mode.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Any, cast

LIMIT = 65536
DATABASE_LIMIT = 8 * 1024**2
PROFILE = "cigar.signed-copy-authority-handoff.v1"


def require(value: bool, code: str) -> None:
    if not value:
        raise ValueError(code)


def deadline(end_ns: int) -> None:
    require(time.monotonic_ns() < end_ns, "AuthorityHandoffOriginalDeadline")


def hex64(value: Any) -> None:
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "AuthorityHandoffDigest")


def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        require(key not in result, "AuthorityHandoffDuplicateKey")
        result[key] = value
    return result


def decode(body: bytes) -> dict[str, Any]:
    require(len(body) <= LIMIT, "AuthorityHandoffFrameBound")
    value = json.loads(body, object_pairs_hook=pairs,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("AuthorityHandoffFiniteJson")))
    require(type(value) is dict, "AuthorityHandoffFrameObject")
    require(body == (json.dumps(value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False) + "\n").encode(), "AuthorityHandoffCanonicalFrame")
    return cast(dict[str, Any], value)


def stable(value: os.stat_result) -> tuple[int, ...]:
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
            value.st_gid, value.st_size, value.st_nlink, value.st_mtime_ns,
            value.st_ctime_ns)


def private_directory(path: Path) -> None:
    require(path.is_absolute() and path.resolve(strict=True) == path
            and not path.is_symlink(), "AuthorityHandoffCanonicalDirectory")
    value = path.stat()
    require(stat.S_ISDIR(value.st_mode) and value.st_uid == os.getuid()
            and stat.S_IMODE(value.st_mode) == 0o700, "AuthorityHandoffPrivateDirectory")


def read_file(path: Path, limit: int, end_ns: int) -> tuple[dict[str, Any], bytes]:
    deadline(end_ns)
    require(path.is_absolute() and path.resolve(strict=True) == path
            and not path.is_symlink(), "AuthorityHandoffCanonicalFile")
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
            and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) & 0o077 == 0
            and before.st_size <= limit, "AuthorityHandoffPrivateFile")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stable(before) == stable(os.fstat(fd)), "AuthorityHandoffFileDrift")
        blocks: list[bytes] = []
        size = 0
        digest = hashlib.sha256()
        while block := os.read(fd, 65536):
            deadline(end_ns)
            size += len(block)
            require(size <= limit, "AuthorityHandoffFrameBound")
            digest.update(block)
            blocks.append(block)
        require(stable(before) == stable(os.fstat(fd)) == stable(path.stat())
                and path.resolve(strict=True) == path and not path.is_symlink()
                and size == before.st_size, "AuthorityHandoffFileDrift")
        deadline(end_ns)
        return {"path": str(path), "bytes": size, "sha256": digest.hexdigest()}, b"".join(blocks)
    finally:
        os.close(fd)


def check_pin(value: Any, end_ns: int, *, expected_path: Path | None = None) -> dict[str, Any]:
    require(type(value) is dict and set(value) == {"path", "bytes", "sha256"}
            and type(value["path"]) is str and type(value["bytes"]) is int
            and 0 <= value["bytes"] <= DATABASE_LIMIT, "AuthorityHandoffPin")
    hex64(value["sha256"])
    path = Path(value["path"])
    require(expected_path is None or path == expected_path, "AuthorityHandoffPathJoin")
    actual, _ = read_file(path, DATABASE_LIMIT, end_ns)
    require(actual == value, "AuthorityHandoffBodyDrift")
    return actual


def publish(path: Path, value: dict[str, Any]) -> dict[str, Any]:
    """Publish a completed file atomically, without replacing any prior name."""
    private_directory(path.parent)
    require(not path.exists() and not path.is_symlink(), "AuthorityHandoffOccupiedFile")
    body = (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode()
    require(len(body) <= LIMIT, "AuthorityHandoffFrameBound")
    partial = path.with_name("." + path.name + ".partial")
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    primary: BaseException | None = None
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
        os.link(partial, path, follow_symlinks=False)
    except BaseException as error:
        primary = error
    finally:
        # This is only this publisher's newly created partial file, not evidence.
        try:
            partial.unlink()
        except BaseException as error:
            if primary is None:
                primary = error
    if primary is not None:
        raise primary
    return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def configuration(value: Any, directory: Path) -> tuple[str, int]:
    private_directory(directory)
    require(type(value) is dict and set(value) == {"schema", "nonce", "original_end_ns"}
            and value["schema"] == PROFILE, "AuthorityHandoffConfiguration")
    hex64(value["nonce"])
    raw = value["original_end_ns"]
    require(type(raw) is str and re.fullmatch(r"[1-9][0-9]{0,18}", raw) is not None
            and int(raw) < 2**63, "AuthorityHandoffClock")
    end = int(raw)
    deadline(end)
    return value["nonce"], end


def resume(value: Any, *, directory: Path, nonce: str, pid: int,
           source: dict[str, Any], end_ns: int) -> dict[str, Any]:
    require(type(value) is dict and set(value) == {"schema", "nonce", "actor_pid",
            "source", "signed_output", "target"}
            and value["schema"] == "cigar.signed-copy-authority-resume.v1"
            and value["nonce"] == nonce and type(value["actor_pid"]) is int
            and value["actor_pid"] == pid, "AuthorityHandoffResumeJoin")
    require(value["source"] == source, "AuthorityHandoffSourceJoin")
    check_pin(source, end_ns, expected_path=directory / "source/broker.sqlite3")
    check_pin(value["signed_output"], end_ns)
    require(value["signed_output"]["path"] not in (source["path"],
            str(directory / "target/broker.sqlite3")), "AuthorityHandoffDistinctOutput")
    check_pin(value["target"], end_ns, expected_path=directory / "target/broker.sqlite3")
    return cast(dict[str, Any], value)


def closed_checkpoint(spec: Any, directory: Path, old_epoch: str,
                      cleanup: dict[str, Any]) -> dict[str, Any]:
    nonce, end_ns = configuration(spec, directory)
    hex64(old_epoch)
    source, _ = read_file(directory / "source/broker.sqlite3", DATABASE_LIMIT, end_ns)
    require(cleanup["complete"] is True and int(cleanup["finished_ns"]) <= int(cleanup["original_end_ns"]),
            "AuthorityHandoffClosedOwnerRequired")
    ready = {"schema": "cigar.signed-copy-authority-closed.v1", "nonce": nonce,
             "actor_pid": os.getpid(), "old_epoch": old_epoch, "source": source,
             "closed_ns": str(time.monotonic_ns()), "cleanup": cleanup,
             "scope": "public-owned-fixture-checkpoint-not-admission"}
    publish(directory / "closed-ready.json", ready)
    path = directory / "resume.json"
    while (not path.exists() and not path.is_symlink()) or (
            path.exists() and not path.is_symlink() and path.stat().st_nlink == 2):
        deadline(end_ns)
        time.sleep(min(0.02, max(0.0, (end_ns - time.monotonic_ns()) / 1e9)))
    _, raw = read_file(path, LIMIT, end_ns)
    accepted = resume(decode(raw), directory=directory, nonce=nonce,
                      pid=os.getpid(), source=source, end_ns=end_ns)
    # Re-read the published source and target immediately before returning.
    resume(accepted, directory=directory, nonce=nonce, pid=os.getpid(), source=source, end_ns=end_ns)
    return {"ready": ready, "resume": accepted, "resumed_ns": str(time.monotonic_ns())}
