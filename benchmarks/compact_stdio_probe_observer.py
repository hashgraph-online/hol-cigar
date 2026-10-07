"""Bounded probe-only OS observation of an explicitly supplied original child PID."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from durable_acceptance_resources import ExecutableObserver


def main():
    raw = sys.stdin.buffer.read(4097)
    if len(raw) > 4096:
        raise ValueError("ProbeObservationBound")
    value = json.loads(raw)
    if type(value) is not dict or set(value) != {"pid", "worker"}:
        raise ValueError("ClosedProbeObservationRequired")
    result = ExecutableObserver().identify(value["pid"], value["worker"])
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
