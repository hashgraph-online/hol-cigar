"""Optional macOS aggregate VM observation of an explicitly owned Node child.

No region detail, stack logging, corpse fork, heap content or runtime flags.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import selectors
import subprocess
import time
from typing import Any

LIMIT = 256 * 1024
POINTS = frozenset({"initial", "hot", "cooldown"})
VMMAP = Path("/usr/bin/vmmap")
PS = Path("/bin/ps")


def bounded_command(
    command: list[str], timeout: float = 3, limit: int = LIMIT
) -> tuple[str, int | None, bytes]:
    """Bound helper output and waiting; kill only this newly spawned helper."""
    if not 0 < timeout <= 10 or not 1 <= limit <= LIMIT:
        raise ValueError("bounded OS helper required")
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={"LC_ALL": "C"},
        )
    except OSError:
        return "start-failed", None, b""
    assert process.stdout is not None
    output = bytearray()
    status = "ok"
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    status = "timeout"
                    break
                for key, _ in selector.select(min(remaining, 0.05)):
                    chunk = os.read(key.fd, 16384)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    if len(output) + len(chunk) > limit:
                        output.extend(chunk[: limit - len(output)])
                        status = "output-limit"
                        break
                    output.extend(chunk)
                if status != "ok":
                    break
            if status != "ok" and process.poll() is None:
                process.kill()
            try:
                process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=2)
                status = "timeout"
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)
    if status == "ok" and process.returncode != 0:
        status = "nonzero"
    return status, process.returncode, bytes(output)


def birth_identity(pid: int) -> str | None:
    status, _, output = bounded_command(
        [str(PS), "-p", str(pid), "-o", "lstart="], limit=1024
    )
    value = output.strip()
    if status != "ok" or not value or b"\n" in value:
        return None
    return hashlib.sha256(
        b"cigar.node-vm-birth.v1\0" + str(pid).encode() + b"\0" + value
    ).hexdigest()


def summary_pid(output: bytes) -> int | None:
    """Only the aggregate report's own process header is accepted as identity."""
    header = re.search(rb"(?m)^Process:\s+[^\r\n\[]+\[(\d+)\]\s*$", output[:8192])
    return int(header[1]) if header else None


class OwnedVmSampler:
    def __init__(self, process: subprocess.Popen[bytes], directory: Path):
        if not VMMAP.is_file() or not PS.is_file():
            raise ValueError("macOS aggregate VM utility unavailable")
        if directory.exists():
            raise ValueError("new protected VM observation destination required")
        self.process = process
        self.pid = process.pid
        self.birth = birth_identity(self.pid)
        self.points: set[str] = set()
        self.directory = directory
        directory.mkdir()
        self.utility_sha256 = hashlib.sha256(VMMAP.read_bytes()).hexdigest()
        self.ps_sha256 = hashlib.sha256(PS.read_bytes()).hexdigest()

    def capture(
        self, point: str, resource_pid: int, elapsed_seconds: float
    ) -> dict[str, Any]:
        if point not in POINTS or point in self.points:
            raise ValueError("new registered VM observation point required")
        self.points.add(point)
        result: dict[str, Any] = {
            "schema": "cigar.node-vm-summary.v1",
            "point": point,
            "pid": self.pid,
            "os_birth_sha256": self.birth,
            "elapsed_seconds": elapsed_seconds,
            "utility_sha256": self.utility_sha256,
            "ps_sha256": self.ps_sha256,
            "command": [str(VMMAP), "-summary", str(self.pid)],
            "release_qualified": False,
            "os_birth_independently_authenticated": False,
            "category_labels_are_descriptive": True,
        }
        if (
            resource_pid != self.pid
            or self.process.poll() is not None
            or self.birth is None
        ):
            result["status"] = "identity-unavailable"
            return result
        before = birth_identity(self.pid)
        if before != self.birth:
            result["status"] = "identity-changed"
            return result
        start = time.monotonic_ns()
        status, returncode, output = bounded_command(result["command"])
        finish = time.monotonic_ns()
        after = birth_identity(self.pid)
        path = self.directory / (point + ".txt")
        with path.open("xb") as stream:
            stream.write(output)
        result.update(
            status=status,
            returncode=returncode,
            start_monotonic_ns=start,
            finish_monotonic_ns=finish,
            duration_ns=finish - start,
            output_bytes=len(output),
            output_sha256=hashlib.sha256(output).hexdigest(),
            output_file=path.name,
            reported_pid=summary_pid(output),
            os_birth_before=before,
            os_birth_after=after,
        )
        result["utility_stable"] = (
            hashlib.sha256(VMMAP.read_bytes()).hexdigest() == self.utility_sha256
            and hashlib.sha256(PS.read_bytes()).hexdigest() == self.ps_sha256
        )
        if status == "ok" and not result["utility_stable"]:
            result["status"] = "utility-changed"
        if status == "ok" and (
            summary_pid(output) != self.pid
            or after != self.birth
            or self.process.poll() is not None
        ):
            result["status"] = "identity-changed"
        return result
