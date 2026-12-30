#!/usr/bin/env python3
"""Bounded SQLite layout diagnostic, never native performance qualification.

Synthetic source-image payloads compare a keyed row table with a four-entry
replay log that checkpoints periodically. Both reconstruct identical state.
Logical application bytes count bound payloads, not physical disk writes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import time


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def fixture(count):
    return {"stable": {"source": "stable", "version": 1, "documents": [
        {"id": f"doc-{index}", "source": "stable", "text": "synthetic independent corpus evidence " * 4}
        for index in range(count)]}, "changed": {"source": "changed", "version": 1,
        "documents": [{"id": "changed", "source": "changed", "text": "version one"}]}}


def run_layout(directory, count, layout, updates=8):
    path = directory / f"{layout}-{count}.sqlite3"
    connection = sqlite3.connect(path)
    connection.executescript("PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA; PRAGMA fullfsync=ON;")
    state = fixture(count)
    if layout == "rows":
        connection.execute("CREATE TABLE evidence (source TEXT PRIMARY KEY, body BLOB NOT NULL)")
        connection.executemany("INSERT INTO evidence VALUES(?,?)", [(key, encode(value)) for key, value in state.items()])
    else:
        connection.execute("CREATE TABLE checkpoint (id INTEGER PRIMARY KEY, body BLOB NOT NULL)")
        connection.execute("CREATE TABLE delta (sequence INTEGER PRIMARY KEY, body BLOB NOT NULL)")
        connection.execute("INSERT INTO checkpoint VALUES(1,?)", [encode(state)])
    connection.commit()
    initial_bytes = sum(len(encode(value)) for value in state.values()) if layout == "rows" else len(encode(state))
    observations = []
    for sequence in range(1, updates + 1):
        changed = {"source": "changed", "version": sequence + 1,
                   "documents": [{"id": "changed", "source": "changed", "text": f"version {sequence + 1}"}]}
        state["changed"] = changed
        started = time.perf_counter_ns()
        payload = encode(changed)
        compaction = layout == "delta-log" and sequence % 4 == 0
        application_bytes = len(payload)
        with connection:
            if layout == "rows":
                connection.execute("UPDATE evidence SET body=? WHERE source='changed'", [payload])
            else:
                connection.execute("INSERT INTO delta VALUES(?,?)", [sequence, payload])
                if compaction:
                    checkpoint = encode(state)
                    application_bytes += len(checkpoint)
                    connection.execute("UPDATE checkpoint SET body=? WHERE id=1", [checkpoint])
                    connection.execute("DELETE FROM delta")
        observations.append({"sequence": sequence, "compaction": compaction,
                             "application_bytes": application_bytes,
                             "transaction_ns": time.perf_counter_ns() - started})
        # An independent read of each transaction reconstructs its whole admitted state.
        if layout == "rows":
            recovered = {source: json.loads(body) for source, body in connection.execute("SELECT source,body FROM evidence")}
        else:
            recovered = json.loads(connection.execute("SELECT body FROM checkpoint WHERE id=1").fetchone()[0])
            for (body,) in connection.execute("SELECT body FROM delta ORDER BY sequence"):
                replacement = json.loads(body)
                recovered[replacement["source"]] = replacement
            assert connection.execute("SELECT count(*) FROM delta").fetchone()[0] < 4
        if recovered != state:
            raise RuntimeError("replayed state differs from independent expected state")
    connection.close()
    return {"layout": layout, "documents": count + 1, "initial_application_bytes": initial_bytes,
            "update_application_bytes": sum(row["application_bytes"] for row in observations),
            "database_file_bytes": path.stat().st_size, "observations": observations,
            "terminal_state_sha256": hashlib.sha256(encode(state)).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--counts", type=int, nargs="+", default=[100, 1000])
    args = parser.parse_args()
    if not args.output.is_absolute() or not 1 <= len(args.counts) <= 4 or any(not 1 <= count <= 1000 for count in args.counts):
        parser.error("absolute fresh output and at most four bounded counts <=1000 required")
    args.output.mkdir()
    plan = {"schema": "cigar.storage-layout-spike.v1", "release_qualification": False,
            "native_codec": False, "counts": args.counts, "updates": 8, "log_compaction_interval": 4,
            "sqlite_version": sqlite3.sqlite_version, "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "limitations": ["shared host diagnostic", "synthetic stand-in codec", "no native authority/fault qualification", "logical application bytes are not physical writes"]}
    (args.output / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    cells = [run_layout(args.output, count, layout) for count in args.counts for layout in ["rows", "delta-log"]]
    for count in args.counts:
        hashes = {cell["terminal_state_sha256"] for cell in cells if cell["documents"] == count + 1}
        assert len(hashes) == 1
    (args.output / "result.json").write_text(json.dumps({**plan, "cells": cells}, indent=2) + "\n")
    print(json.dumps({"cells": len(cells), "state_replay": "passed", "release_qualification": False}))


if __name__ == "__main__":
    main()
