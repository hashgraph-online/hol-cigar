"""Real POSIX executable selection; no SDK/native processes or skipped cases."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

from benchmark_test_executables import kernel_python_executable, node_executable
from durable_acceptance_resources import ExecutableObserver


class BenchmarkExecutableTests(unittest.TestCase):
    def test_path_launches_original_node(self) -> None:
        executable = node_executable()
        self.assertTrue(Path(executable).is_absolute())
        self.assertEqual(Path(executable).resolve(strict=True), Path(executable))
        self.assertTrue(stat.S_ISREG(Path(executable).stat().st_mode))
        program = "process.stdout.write(JSON.stringify({marker:'cigar-benchmark-node-v1',executable:require('node:fs').realpathSync(process.execPath)}))"
        child = subprocess.Popen([executable, "-e", program], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            stdout, stderr = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 0)
            self.assertEqual(stderr, b"")
            self.assertLessEqual(len(stdout), 8192)
            self.assertEqual(json.loads(stdout), {"marker": "cigar-benchmark-node-v1", "executable": executable})
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            assert child.stdout is not None and child.stderr is not None
            child.stdout.close()
            child.stderr.close()

    def test_absolute_override_selects_real_file(self) -> None:
        executable = node_executable()
        self.assertEqual(node_executable({"CIGAR_BENCHMARK_TEST_NODE": executable, "PATH": "/absent"}), executable)

    def test_alias_resolves_actual_file(self) -> None:
        executable = node_executable()
        with tempfile.TemporaryDirectory() as directory:
            alias = Path(directory).resolve() / "owned-node-alias"
            alias.symlink_to(executable)
            self.assertEqual(node_executable({"CIGAR_BENCHMARK_TEST_NODE": str(alias)}), executable)

    def test_relative_override_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "AbsoluteBenchmarkExecutableRequired"):
            node_executable({"CIGAR_BENCHMARK_TEST_NODE": "node"})

    def test_empty_override_has_no_path_fallback(self) -> None:
        with self.assertRaisesRegex(ValueError, "BenchmarkExecutablePathRequired"):
            node_executable({"CIGAR_BENCHMARK_TEST_NODE": "", "PATH": os.environ.get("PATH", "")})

    def test_missing_path_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(shutil.which("node", path=directory))
            with self.assertRaisesRegex(ValueError, "BenchmarkNodeUnavailable"):
                node_executable({"PATH": directory})

    def test_directory_and_nonexecutable_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            nonexecutable = root / "never-executed"
            nonexecutable.write_bytes(b"Synthetic refusal fixture; never launched.\n")
            nonexecutable.chmod(0o600)
            for path in (root, nonexecutable):
                with self.subTest(path=path.name):
                    with self.assertRaisesRegex(ValueError, "RegularExecutableBenchmarkRuntimeRequired"):
                        node_executable({"CIGAR_BENCHMARK_TEST_NODE": str(path)})

    def test_python_is_actual_kernel_executable(self) -> None:
        actual = str(ExecutableObserver().executable(os.getpid()))
        self.assertEqual(kernel_python_executable(), actual)
        self.assertTrue(Path(actual).is_absolute())
        self.assertTrue(stat.S_ISREG(Path(actual).stat().st_mode))
        self.assertTrue(os.access(actual, os.X_OK))


if __name__ == "__main__":
    unittest.main()
