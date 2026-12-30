"""Explicit offline store operations. Stop the broker owner before invoking this tool."""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, cast

from cigar_sdk.local_runtime import LocalContextError, resolve_local_worker

_CAPABILITY_ERRORS = (ValueError, TypeError, UnicodeError, RecursionError)
_REPLY_ERRORS = (ValueError, KeyError, TypeError, UnicodeError, RecursionError)
_BOUND = 65_536
_MODES = ("sqlite-checkpoint.v1", "sqlite-rows.v1")
_OPERATIONS = ("verify", "backup", "restore", "migrate-to-rows", "compact-copy")
_COMPACT_CAPABILITY = "storage.compact-copy.v1"
_CODES = {"InvalidInput", "Unavailable", "Quota", "Integrity", "Stale", "Conflict", "AccessDenied"}


class _Failure(Exception):
    def __init__(self, code: str, *, started: bool, stopped: bool = True, known: bool = False) -> None:
        self.code, self.started, self.stopped, self.known = code, started, stopped, known


def _loads(raw: bytes) -> Any:
    def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def nonfinite(_: str) -> Any:
        raise ValueError

    return json.loads(raw.decode("utf-8"), object_pairs_hook=members, parse_constant=nonfinite)


def _reply(raw: bytes, operation: str, mode: str) -> dict[str, Any]:
    value = _loads(raw)
    if not isinstance(value, dict):
        raise ValueError
    if value.get("ok") is False:
        if (
            set(value) != {"ok", "error", "source_modified", "output_state", "retry"}
            or value["error"] not in _CODES
            or value["source_modified"] is not False
            or value["output_state"] != "unverified_possible"
            or value["retry"] != "reconcile_output"
        ):
            raise ValueError
        raise _Failure(value["error"], started=True, known=True)
    if value.get("ok") is not True or set(value) != {"ok", "result"}:
        raise ValueError
    result = value["result"]
    if operation == "compact-copy":
        return _compact_result(result, mode)
    fields = {"schema", "mode", "verified", "evidence_sha256", "source_modified"}
    if operation != "verify":
        fields |= {"activation", "failed_output_policy"}
    digest = result.get("evidence_sha256") if isinstance(result, dict) else None
    expected_mode = "sqlite-rows.v1" if operation == "migrate-to-rows" else mode
    if (
        not isinstance(result, dict)
        or set(result) != fields
        or result["schema"] != "cigar.storage-maintenance.v1"
        or result["mode"] != expected_mode
        or result["verified"] is not True
        or result["source_modified"] is not False
        or not isinstance(digest, str)
        or len(digest) != 64
        or any(c not in "0123456789abcdef" for c in digest)
        or (
            operation != "verify"
            and (
                result["activation"] != "explicit"
                or result["failed_output_policy"] != "retain and reject until verified"
            )
        )
    ):
        raise ValueError
    return result


def _compact_result(
    result: Any,
    mode: str,
    *,
    max_cells: int = 4_000_000,
    max_proof_bytes: int = 4 * 1024**3,
    max_database_bytes: int = 2 * 1024**3,
) -> dict[str, Any]:
    numeric = {
        "cell_count",
        "cell_bytes",
        "page_size",
        "source_page_count",
        "source_freelist_count",
        "output_page_count",
        "output_freelist_count",
        "source_file_bytes",
        "output_file_bytes",
    }
    hashes = {"source_database_sha256", "output_database_sha256", "full_cells_sha256", "evidence_sha256"}
    fields = (
        numeric
        | hashes
        | {"schema", "capability", "mode", "verified", "source_modified", "activation", "failed_output_policy"}
    )
    if (
        type(result) is not dict
        or set(result) != fields
        or result["schema"] != "cigar.storage-compact-result.v1"
        or result["capability"] != _COMPACT_CAPABILITY
        or result["mode"] != mode
        or result["verified"] is not True
        or result["source_modified"] is not False
        or result["activation"] != "explicit"
        or result["failed_output_policy"] != "retain and reject until verified"
    ):
        raise ValueError
    if any(type(result[key]) is not int or not 0 <= result[key] <= 9_007_199_254_740_991 for key in numeric):
        raise ValueError
    if any(
        type(result[key]) is not str or len(result[key]) != 64 or any(c not in "0123456789abcdef" for c in result[key])
        for key in hashes
    ):
        raise ValueError
    if (
        result["page_size"] != 4096
        or not 1 <= result["cell_count"] <= 4_000_000
        or result["output_page_count"] > result["source_page_count"]
        or result["output_freelist_count"] != 0
    ):
        raise ValueError
    if result["cell_count"] > max_cells or not 0 < result["cell_bytes"] <= max_proof_bytes:
        raise ValueError
    for prefix in ("source", "output"):
        if (
            not 0 < result[f"{prefix}_page_count"] <= max_database_bytes // 4096
            or not 0 < result[f"{prefix}_file_bytes"] <= max_database_bytes
            or result[f"{prefix}_freelist_count"] > result[f"{prefix}_page_count"]
            or result[f"{prefix}_file_bytes"] != result[f"{prefix}_page_count"] * 4096
        ):
            raise ValueError
    return cast(dict[str, Any], result)


def _compact_capability(raw: bytes) -> None:
    value = _loads(raw)
    if (
        type(value) is not dict
        or set(value) not in ({"schema", "capability", "supported"}, {"schema", "supported"})
        or value["schema"] != "cigar.storage-compact-capabilities.v1"
        or type(value["supported"]) is not bool
        or ("capability" in value and type(value["capability"]) is not str)
    ):
        raise ValueError
    if value.get("capability") != _COMPACT_CAPABILITY or value["supported"] is False:
        raise _Failure("UnsupportedCapability", started=False)


def _execute(binary: Path, frame: bytes, timeout: float, flag: str = "--broker-maintenance") -> bytes:
    """One trusted worker, bounded pipes and deadline; no inherited credentials or retry."""
    deadline = time.monotonic() + timeout
    environment = {
        key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR", "LANG", "SYSTEMROOT") if key in os.environ
    }
    try:
        process = subprocess.Popen(
            [str(binary), flag],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            close_fds=True,
            shell=False,
            bufsize=0,
        )
    except OSError:
        raise _Failure("WorkerUnavailable", started=False) from None
    assert process.stdin is not None and process.stdout is not None and process.stderr is not None
    overflow, io_error = threading.Event(), threading.Event()
    output = bytearray()

    def read(pipe: Any, retain: bool) -> None:
        size = 0
        try:
            while chunk := pipe.read(4096):
                size += len(chunk)
                if size > _BOUND:
                    overflow.set()
                    return
                if retain:
                    output.extend(chunk)
        except OSError, ValueError:
            io_error.set()
        finally:
            pipe.close()

    def write() -> None:
        assert process.stdin is not None
        try:
            view = memoryview(frame)
            while view:
                count = process.stdin.write(view)
                if not count:
                    raise OSError
                view = view[count:]
        except OSError, ValueError:
            io_error.set()
        finally:
            process.stdin.close()

    threads = [
        threading.Thread(target=read, args=(process.stdout, True), daemon=True),
        threading.Thread(target=read, args=(process.stderr, False), daemon=True),
        threading.Thread(target=write, daemon=True),
    ]
    failure: str | None = None
    started_threads: list[threading.Thread] = []
    try:
        for thread in threads:
            thread.start()
            started_threads.append(thread)
        while True:
            if overflow.is_set() or io_error.is_set():
                failure = "Transport"
                break
            if process.poll() is not None and all(not thread.is_alive() for thread in started_threads):
                if process.returncode != 0:
                    failure = "Transport"
                break
            if time.monotonic() >= deadline:
                failure = "Timeout"
                break
            time.sleep(min(0.01, max(0, deadline - time.monotonic())))
    except Exception:
        failure = "Transport"
    finally:
        cleanup = time.monotonic() + 1.0
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=max(0, cleanup - time.monotonic()))
        except OSError, subprocess.TimeoutExpired:
            pass
        for thread in started_threads:
            thread.join(timeout=max(0, cleanup - time.monotonic()))
        # A failed thread start leaves its streams without an I/O owner.
        for thread, pipe in zip(threads, (process.stdout, process.stderr, process.stdin), strict=True):
            if thread not in started_threads:
                pipe.close()
    stopped = process.poll() is not None and all(not thread.is_alive() for thread in started_threads)
    if failure is not None or not stopped or overflow.is_set() or io_error.is_set():
        raise _Failure(failure or "Transport", started=True, stopped=stopped)
    return bytes(output)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cigar-store", description=__doc__)
    parser.add_argument("operation", choices=_OPERATIONS)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--source", required=True, help="absolute closed owned store directory")
    parser.add_argument("--destination", help="absolute new output directory; never activated automatically")
    parser.add_argument("--mode", choices=_MODES, default=_MODES[0])
    parser.add_argument("--worker", help="absolute trusted matching worker; bundled bytes are reverified by default")
    parser.add_argument(
        "--timeout", type=float, default=30.0, help="total worker deadline in seconds (0 < value <= 300)"
    )
    parser.add_argument("--max-database-bytes", type=int)
    parser.add_argument("--max-checkpoint-bytes", type=int)
    parser.add_argument("--max-journal-records", type=int)
    parser.add_argument("--max-cells", type=int, help="compact-copy only; maximum typed cells (1..4000000)")
    parser.add_argument("--max-proof-bytes", type=int, help="compact-copy only; bounded full-cell stream bytes")
    args = parser.parse_args(argv)
    try:
        for value in (args.domain, args.source, args.destination, args.worker):
            if value is not None:
                try:
                    value.encode("utf-8", errors="strict")
                except UnicodeError:
                    raise _Failure("InvalidInput", started=False) from None
                if "\0" in value:
                    raise _Failure("InvalidInput", started=False)
        if (
            not args.domain
            or len(args.domain.encode("utf-8")) > 4096
            or not math.isfinite(args.timeout)
            or not 0 < args.timeout <= 300
            or not Path(args.source).is_absolute()
            or (args.operation == "verify") != (args.destination is None)
            or (args.destination is not None and not Path(args.destination).is_absolute())
            or (args.operation == "migrate-to-rows" and args.mode != _MODES[0])
            or (args.operation != "compact-copy" and (args.max_cells is not None or args.max_proof_bytes is not None))
            or (args.max_cells is not None and not 1 <= args.max_cells <= 4_000_000)
            or (args.max_proof_bytes is not None and not 65536 <= args.max_proof_bytes <= 4 * 1024**3)
        ):
            raise _Failure("InvalidInput", started=False)
        bounds: dict[str, int] = {}
        for key in ("max_database_bytes", "max_checkpoint_bytes", "max_journal_records"):
            value = getattr(args, key)
            if value is not None:
                if not 0 < value <= (4096 if key == "max_journal_records" else 9_007_199_254_740_991):
                    raise _Failure("InvalidInput", started=False)
                bounds[key] = value
        checkpoint_bytes = bounds.get("max_checkpoint_bytes", 64 * 1024**2)
        database_bytes = bounds.get("max_database_bytes", 256 * 1024**2)
        if (
            not 1024 <= checkpoint_bytes <= 512 * 1024**2
            or database_bytes > 2 * 1024**3
            or database_bytes < 2 * checkpoint_bytes + 65536
        ):
            raise _Failure("InvalidInput", started=False)
        request: dict[str, Any] = {
            "operation": args.operation.replace("-", "_"),
            "domain": args.domain,
            "mode": args.mode,
            "source": {"directory": args.source, "create_directory": False, **bounds},
        }
        if args.destination is not None:
            request["destination"] = {"directory": args.destination, "create_directory": True, **bounds}
        if args.operation == "compact-copy":
            del request["operation"]
            request.update(
                schema="cigar.storage-compact-request.v1",
                required_capability=_COMPACT_CAPABILITY,
                timeout_seconds=math.ceil(args.timeout),
                max_cells=args.max_cells or 4_000_000,
                max_proof_bytes=args.max_proof_bytes or 2 * 1024**3,
            )
        frame = (json.dumps(request, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")
        if len(frame) > _BOUND:
            raise _Failure("InvalidInput", started=False)
        try:
            binary = resolve_local_worker(args.worker)
        except LocalContextError as error:
            raise _Failure(error.code, started=False) from None
        if args.operation == "compact-copy":
            deadline = time.monotonic() + args.timeout
            try:
                _compact_capability(_execute(binary, b"", args.timeout, "--broker-compact-capabilities"))
            except _Failure as failure:
                raise _Failure(failure.code, started=False, stopped=failure.stopped) from None
            except _CAPABILITY_ERRORS:
                raise _Failure("Transport", started=False) from None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _Failure("Timeout", started=False)
            raw = _execute(binary, frame, remaining, "--broker-compact-copy")
        else:
            raw = _execute(binary, frame, args.timeout)
        try:
            result = _reply(raw, args.operation, args.mode)
            if args.operation == "compact-copy":
                _compact_result(
                    result,
                    args.mode,
                    max_cells=request["max_cells"],
                    max_proof_bytes=request["max_proof_bytes"],
                    max_database_bytes=min(bounds.get("max_database_bytes", 256 * 1024**2), 2 * 1024**3),
                )
        except _REPLY_ERRORS:
            raise _Failure("Transport", started=True) from None
        print(
            json.dumps(
                {
                    "schema": "cigar.store-compact-cli.v1"
                    if args.operation == "compact-copy"
                    else "cigar.store-cli.v1",
                    "status": "verified",
                    "operation": args.operation,
                    "result": result,
                    "worker_stopped": True,
                    "activated": False,
                }
            )
        )
        return 0
    except _Failure as error:
        print(
            json.dumps(
                {
                    "schema": "cigar.store-compact-cli.v1"
                    if args.operation == "compact-copy"
                    else "cigar.store-cli.v1",
                    "status": "error",
                    "operation": args.operation,
                    "error_code": error.code,
                    "source_modified": False if not error.started or error.known else None,
                    "output_state": "unverified_possible" if error.started else "not_started",
                    "retry": "reconcile_output" if error.started else "correct_input",
                    "worker_stopped": error.stopped,
                    "activated": False,
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
