"""One owned offline native restore of a verified synthetic compact copy."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any


def main() -> int:
    body = Path(sys.argv[1]).read_bytes()
    if len(body) > 65536:
        raise ValueError("RestoreConfigurationBound")
    config: dict[str, Any] = json.loads(body)
    request = {"operation": "restore", "domain": "fixture",
        "mode": "sqlite-rows.v1" if config["codec"] == 3 else "sqlite-checkpoint.v1",
        "source": {"directory": config["source"], "create_directory": False},
        "destination": {"directory": config["directory"], "create_directory": True},
        "graph": {"max_documents": 4}}
    raw = json.dumps(request, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > 65536:
        raise ValueError("RestoreInputBound")
    start = time.monotonic_ns()
    child = subprocess.Popen([config["worker"], "--broker-maintenance"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    primary: BaseException | None = None
    stdout, stderr = b"", b""
    try:
        stdout, stderr = child.communicate(raw, timeout=10)
        if len(stdout) > 65536 or len(stderr) > 65536 or child.returncode != 0:
            raise ValueError("RestoreOriginalFrameOrTerminal")
        reply = json.loads(stdout)
        if reply.get("ok") is not True or reply["result"].get("verified") is not True or reply["result"].get("source_modified") is not False:
            raise ValueError("RestoreNativeRefusal")
    except BaseException as error:
        primary = error
        if isinstance(error, subprocess.TimeoutExpired):
            stdout = error.output or b""
            stderr = error.stderr or b""
    finally:
        cleanup_start = time.monotonic_ns()
        cleanup_end = cleanup_start + 5_000_000_000
        secondary: BaseException | None = None
        try:
            if child.returncode is None:
                child.kill()
                stdout, stderr = child.communicate(timeout=max(0.001, (cleanup_end - time.monotonic_ns()) / 1e9))
        except BaseException as error:
            secondary = error
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                try:
                    stream.close()
                except BaseException as error:
                    if secondary is None:
                        secondary = error
        finished = time.monotonic_ns()
        result = {"schema": "cigar.copied-store-owned-restore.v1", "started_ns": start,
            "pid": child.pid, "returncode": child.returncode, "request": request,
            "stdout": stdout[:65536].decode("utf8", "replace"), "stderr": stderr[:65536].decode("utf8", "replace"),
            "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
            "cleanup": {"started_ns": cleanup_start, "original_end_ns": cleanup_end,
                "finished_ns": finished, "reaped": child.returncode is not None,
                "streams_closed": all(stream is None or stream.closed for stream in (child.stdin, child.stdout, child.stderr))},
            "primary_error_class": None if primary is None else type(primary).__name__,
            "secondary_error_class": None if secondary is None else type(secondary).__name__,
            "release_qualified": False}
        print(json.dumps(result, separators=(",", ":"), allow_nan=False))
        if primary is None and secondary is not None:
            primary = secondary
        if primary is None and finished > cleanup_end:
            primary = ValueError("RestoreOriginalCleanupDeadline")
    if primary is not None:
        raise primary
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
