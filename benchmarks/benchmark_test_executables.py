"""Fail-closed executable selection for POSIX offline benchmark tests."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
from typing import Mapping


def canonical_executable(value: str) -> str:
    if type(value) is not str or not value or len(value) > 4096:
        raise ValueError("BenchmarkExecutablePathRequired")
    path = Path(value)
    if not path.is_absolute():
        raise ValueError("AbsoluteBenchmarkExecutableRequired")
    resolved = path.resolve(strict=True)
    if not stat.S_ISREG(resolved.stat().st_mode) or not os.access(resolved, os.X_OK):
        raise ValueError("RegularExecutableBenchmarkRuntimeRequired")
    return str(resolved)


def node_executable(environment: Mapping[str, str] | None = None) -> str:
    values = os.environ if environment is None else environment
    selected: str | None
    if "CIGAR_BENCHMARK_TEST_NODE" in values:
        selected = values["CIGAR_BENCHMARK_TEST_NODE"]
    else:
        selected = shutil.which("node", path=values.get("PATH", ""))
        if selected is None:
            raise ValueError("BenchmarkNodeUnavailable")
    return canonical_executable(selected)


def kernel_python_executable() -> str:
    from durable_acceptance_resources import ExecutableObserver
    return canonical_executable(str(ExecutableObserver().executable(os.getpid())))
