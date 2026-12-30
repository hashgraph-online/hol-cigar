"""Exact AST function extraction: no builder/native/SDK imports."""

from pathlib import Path
import ast
import hashlib
import json
import math
import os
import runpy
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

SOURCE = Path(
    os.environ.get(
        "NATIVE_BUILDER_TEST_SOURCE",
        str(Path(__file__).resolve().parents[1] / "build_context_worker.py"),
    )
)
_DEFAULT_EVIDENCE = None
if "SYNTHETIC_EVIDENCE" in os.environ:
    EVIDENCE = Path(os.environ["SYNTHETIC_EVIDENCE"])
else:
    _DEFAULT_EVIDENCE = tempfile.TemporaryDirectory(prefix="native-capture-tests-")
    EVIDENCE = Path(_DEFAULT_EVIDENCE.name).resolve()
tree = ast.parse(SOURCE.read_text())
nodes = []
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name == "run_bounded_command":
        nodes.append(node)
    if isinstance(node, ast.Assign) and any(
        isinstance(t, ast.Name)
        and t.id in {"COMMAND_CAPTURE_LIMIT", "RETAINED_COMMAND_OWNERS"}
        for t in node.targets
    ):
        nodes.append(node)
namespace = dict(
    Path=Path,
    math=math,
    hashlib=hashlib,
    subprocess=subprocess,
    time=time,
    threading=threading,
    canonical_json_bytes=lambda row: (json.dumps(row, sort_keys=True) + "\n").encode(),
)
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), "exec"), namespace)
run = namespace["run_bounded_command"]


class CaptureTests(unittest.TestCase):
    def invoke(self, code, **kwargs):
        temporary = tempfile.TemporaryDirectory(dir=EVIDENCE)
        self.addCleanup(temporary.cleanup)
        logs = Path(temporary.name)
        out, row = run(
            [sys.executable, "-I", "-B", "-c", code],
            cwd=logs,
            env={"PATH": "/usr/bin:/bin"},
            logs=logs,
            name="synthetic",
            timeout=1,
            **kwargs,
        )
        stored = json.loads((logs / "synthetic.receipt.json").read_bytes())
        self.assertEqual(stored, row)
        for index, suffix in enumerate(["stdout", "stderr"]):
            body = (logs / ("synthetic." + suffix)).read_bytes()
            self.assertEqual(len(body), row["captured_bytes"][index])
            self.assertEqual(hashlib.sha256(body).hexdigest(), row[suffix + "_sha256"])
        return out, row, logs

    def test_simultaneous_stdout_stderr(self):
        out, row, _ = self.invoke(
            'import os,threading; t=threading.Thread(target=lambda:os.write(2,b"e"*131072));t.start();os.write(1,b"o"*131072);t.join()'
        )
        self.assertEqual(out, b"o" * 131072)
        self.assertIsNone(row["primary_error"])
        self.assertTrue(row["cleanup_complete"])
        self.assertEqual(row["captured_bytes"], [131072, 131072])

    def test_stdout_overflow(self):
        out, row, _ = self.invoke(
            'import os,time;os.write(1,b"x"*65536);time.sleep(10)', stdout_limit=100
        )
        self.assertEqual(len(out), 100)
        self.assertEqual(row["primary_error"], "StdoutOverflow")
        self.assertTrue(row["cleanup_complete"])

    def test_stderr_overflow(self):
        _, row, _ = self.invoke(
            'import os,time;os.write(2,b"x"*65536);time.sleep(10)', stderr_limit=100
        )
        self.assertEqual(row["captured_bytes"][1], 100)
        self.assertEqual(row["primary_error"], "StderrOverflow")

    def test_nonzero_terminal(self):
        _, row, _ = self.invoke("raise SystemExit(7)")
        self.assertEqual(row["exit_code"], 7)
        self.assertEqual(row["primary_error"], "CommandNonzero")

    def test_timeout_retains_primary(self):
        _, row, _ = self.invoke("import time;time.sleep(10)")
        self.assertEqual(row["primary_error"], "TimeoutError")
        self.assertTrue(row["cleanup_complete"])

    def test_bytes_stdin_while_both_streams_flow(self):
        payload = b"a" * 200000
        out, row, _ = self.invoke(
            'import sys,os;data=sys.stdin.buffer.read();os.write(2,b"err");sys.stdout.buffer.write(data)',
            input_bytes=payload,
        )
        self.assertEqual(out, payload)
        self.assertTrue(row["cleanup_complete"])

    def test_descendant_held_pipes_explicitly_retained(self):
        # Child inherits test owner's group. Cleanup its exact synthetic PID, not a native group.
        temporary = tempfile.TemporaryDirectory(dir=EVIDENCE)
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        pidfile = root / "pid"
        child = "import time;time.sleep(20)"
        code = (
            'import subprocess,sys;from pathlib import Path;p=subprocess.Popen([sys.executable,"-I","-B","-c",'
            + repr(child)
            + "]);Path("
            + repr(str(pidfile))
            + ").write_text(str(p.pid))"
        )
        try:
            _, row = run(
                [sys.executable, "-I", "-B", "-c", code],
                cwd=root,
                env={"PATH": "/usr/bin:/bin"},
                logs=root,
                name="held",
                timeout=0.2,
                cleanup_seconds=0.3,
            )
            self.assertEqual(row["primary_error"], "TimeoutError")
            self.assertFalse(row["cleanup_complete"])
            self.assertIn("RetainedPipeOwner", row["cleanup_errors"])
            self.assertTrue(namespace["RETAINED_COMMAND_OWNERS"])
        finally:
            if pidfile.exists():
                try:
                    os.kill(int(pidfile.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass
        end = time.monotonic() + 2
        while namespace["RETAINED_COMMAND_OWNERS"] and time.monotonic() < end:
            time.sleep(0.01)
        self.assertFalse(namespace["RETAINED_COMMAND_OWNERS"])

    def test_no_detached_process_group(self):
        out, row, _ = self.invoke("import os;print(os.getpgrp())")
        self.assertEqual(int(out), os.getpgrp())
        self.assertTrue(row["inherited_process_group"])

    def test_exact_caps_admit(self):
        out, row, _ = self.invoke(
            'import os;os.write(1,b"x"*100);os.write(2,b"y"*100)',
            stdout_limit=100,
            stderr_limit=100,
        )
        self.assertEqual(len(out), 100)
        self.assertIsNone(row["primary_error"])

    def test_invalid_capture_profile_refuses_before_launch(self):
        with tempfile.TemporaryDirectory(dir=EVIDENCE) as t:
            root = Path(t)
            _, row = run(
                [sys.executable, "-I", "-B", "-c", "raise SystemExit(99)"],
                cwd=root,
                env={"PATH": "/usr/bin:/bin"},
                logs=root,
                name="invalid",
                stdout_limit=True,
            )
            self.assertIsNone(row["exit_code"])
            self.assertEqual(row["primary_error"], "ValueError")
            self.assertFalse((root / "invalid.stdout").exists())
            self.assertFalse((root / "invalid.stderr").exists())

    def test_predecessor_accepts_five_mebibyte_stdout(self):
        before = (
            Path(__file__).resolve().parent
            / "fixtures/build_context_worker_run_before.py"
        )
        predecessor_runner = runpy.run_path(str(before))["predecessor_runner"]
        with tempfile.TemporaryDirectory(dir=EVIDENCE) as t:
            root = Path(t)
            logs = root / "logs"
            logs.mkdir()
            old_run = predecessor_runner(
                ROOT=root,
                env={"PATH": "/usr/bin:/bin"},
                logs=logs,
                checks=[],
                output=root,
                digest=lambda path: hashlib.sha256(path.read_bytes()).hexdigest(),
                canonical_json_bytes=namespace["canonical_json_bytes"],
                ReleaseError=RuntimeError,
            )
            out = old_run(
                "old-five-mib",
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    'import os;os.write(1,b"x"*(5*1024*1024))',
                ],
            )
            self.assertEqual(len(out), 5 * 1024 * 1024)
            self.assertEqual((logs / "old-five-mib.stdout").stat().st_size, len(out))
            # Persist old behavior receipt, without emitting captured payload.
            evidence = EVIDENCE
            (evidence / "predecessor-negative.stdout").write_bytes(out)
            (evidence / "predecessor-negative.json").write_bytes(
                namespace["canonical_json_bytes"](
                    {
                        "accepted_bytes": len(out),
                        "stdout_sha256": hashlib.sha256(out).hexdigest(),
                        "exact_old_nested_run": True,
                    }
                )
            )

    def test_partial_reader_startup_retains_failure_receipt(self):
        original = threading.Thread.start
        calls = [0]

        def fault(thread):
            calls[0] += 1
            if calls[0] == 2:
                raise RuntimeError("synthetic startup failure")
            return original(thread)

        threading.Thread.start = fault
        try:
            _, row, _ = self.invoke("import time;time.sleep(10)")
        finally:
            threading.Thread.start = original
        self.assertEqual(row["primary_error"], "RuntimeError")
        self.assertTrue(row["cleanup_complete"])
        self.assertFalse(namespace["RETAINED_COMMAND_OWNERS"])

    def test_writer_startup_failure_closes_unadopted_input(self):
        original = threading.Thread.start
        calls = [0]

        def fault(thread):
            calls[0] += 1
            if calls[0] == 3:
                raise RuntimeError("synthetic input startup failure")
            return original(thread)

        threading.Thread.start = fault
        try:
            _, row, _ = self.invoke(
                "import sys;sys.stdin.buffer.read()", input_bytes=b"input"
            )
        finally:
            threading.Thread.start = original
        self.assertEqual(row["primary_error"], "RuntimeError")
        self.assertTrue(row["cleanup_complete"])
        self.assertFalse(namespace["RETAINED_COMMAND_OWNERS"])

    def test_real_input_short_writes_preserve_exact_bytes(self):
        original = subprocess.Popen

        class ShortInput:
            def __init__(self, stream):
                self.stream = stream

            def write(self, body):
                return self.stream.write(body[:3])

            def close(self):
                return self.stream.close()

            @property
            def closed(self):
                return self.stream.closed

        def spawn(*args, **kwargs):
            process = original(*args, **kwargs)
            if process.stdin is not None:
                process.stdin = ShortInput(process.stdin)
            return process

        subprocess.Popen = spawn
        try:
            out, row, _ = self.invoke(
                "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())",
                input_bytes=b"exact short write input" * 100,
            )
        finally:
            subprocess.Popen = original
        self.assertEqual(out, b"exact short write input" * 100)
        self.assertIsNone(row["primary_error"])
        self.assertTrue(row["cleanup_complete"])

    def test_actual_output_short_writes_keep_log_digest_exact(self):
        original = Path.open

        class ShortLog:
            def __init__(self, stream):
                self.stream = stream

            def write(self, body):
                return self.stream.write(body[:3])

            def close(self):
                return self.stream.close()

            @property
            def closed(self):
                return self.stream.closed

        def open_log(path, *args, **kwargs):
            stream = original(path, *args, **kwargs)
            return (
                ShortLog(stream)
                if path.name.endswith((".stdout", ".stderr"))
                and args
                and args[0] == "xb"
                else stream
            )

        Path.open = open_log
        try:
            out, row, _ = self.invoke(
                'import os;os.write(1,b"out"*1000);os.write(2,b"err"*1000)'
            )
        finally:
            Path.open = original
        self.assertEqual(out, b"out" * 1000)
        self.assertEqual(row["captured_bytes"], [3000, 3000])
        self.assertIsNone(row["primary_error"])

    def test_final_registry_empty(self):
        self.assertFalse(namespace["RETAINED_COMMAND_OWNERS"])


class OfflinePackageTests(unittest.TestCase):
    """Real Cargo archive resolution; no compilation or dependency build scripts."""

    def test_unpublished_adapter_resolves_from_genuine_archive_offline(self):
        import shutil
        import tarfile
        import tomllib

        sys.path.insert(0, str(SOURCE.parent))
        import context_native_sources
        import evidence_workspace

        cargo = os.environ.get("NATIVE_BUILDER_TEST_CARGO") or shutil.which("cargo")
        self.assertTrue(cargo, "ROOT must supply the enrolled Cargo 1.92 executable")
        root = Path(tempfile.mkdtemp(dir=EVIDENCE, prefix="offline-package-"))
        workspace = root / "workspace"
        workspace.mkdir()
        vendor = root / "vendor"
        vendor.mkdir()
        home = root / "cargo-home"
        home.mkdir()
        (home / "config.toml").write_text(
            '[net]\noffline = true\n[source.crates-io]\nreplace-with = "fixture-vendor"\n[source.fixture-vendor]\ndirectory = '
            + json.dumps(str(vendor))
            + "\n"
        )
        (workspace / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["adapter", "context", "vendor-fixture"]\n'
        )
        for directory, name, version in [
            ("adapter", "cigar-windows-ipc", "0.9.4"),
            ("context", "cigar-context", "0.15.0"),
            ("vendor-fixture", "fixture-vendor", "1.0.0"),
        ]:
            crate = workspace / directory
            (crate / "src").mkdir(parents=True)
            manifest = (
                '[package]\nname = "'
                + name
                + '"\nversion = "'
                + version
                + '"\nedition = "2021"\npublish = ["crates-io"]\n'
            )
            if directory == "context":
                manifest += '[target.\'cfg(windows)\'.dependencies]\ncigar-windows-ipc = { version = "=0.9.4", path = "../adapter", optional = true, default-features = false }\n'
            (crate / "Cargo.toml").write_text(manifest)
            (crate / "src/lib.rs").write_text("pub fn fixture() {}\n")
        env = {
            "PATH": str(Path(cargo).parent) + os.pathsep + "/usr/bin:/bin",
            "CARGO_HOME": str(home),
            "CARGO_TARGET_DIR": str(root / "target"),
            "TMPDIR": str(root / "temporary"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
        (root / "temporary").mkdir()
        logs = root / "logs"
        logs.mkdir()
        records = []

        def command(name, argv):
            self.assertFalse(
                (logs / (name + ".receipt.json")).exists(),
                "raw receipt name must be exclusive",
            )
            out, row = run(
                argv, cwd=workspace, env=env, logs=logs, name=name, timeout=30
            )
            records.append(row)
            (root / "command-receipts.json").write_bytes(
                namespace["canonical_json_bytes"](records)
            )
            self.assertTrue(row["cleanup_complete"])
            self.assertEqual(row["cleanup_errors"], [])
            if row["primary_error"]:
                raise RuntimeError(name + " failed: " + str(row["primary_error"]))
            return out

        command("fixture-lock", [cargo, "generate-lockfile", "--offline"])
        command(
            "fixture-vendor-package",
            [
                cargo,
                "package",
                "--locked",
                "--offline",
                "--no-verify",
                "--allow-dirty",
                "-p",
                "fixture-vendor",
            ],
        )
        vendor_archive = root / "target/package/fixture-vendor-1.0.0.crate"
        vendor_members = context_native_sources.read_archive(
            vendor_archive, "fixture-vendor-1.0.0"
        )
        vendored = vendor / "fixture-vendor-1.0.0"
        vendored.mkdir(mode=0o700)
        for name, payload in vendor_members.items():
            file = vendored / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(payload)
        with tarfile.open(vendor_archive, "r:gz") as archive:
            for member in archive:
                if member.isfile():
                    relative = member.name.split("/", 1)[1]
                    (vendored / relative).chmod(member.mode & 0o755)
        (vendored / ".cargo-checksum.json").write_bytes(
            namespace["canonical_json_bytes"](
                {
                    "package": hashlib.sha256(vendor_archive.read_bytes()).hexdigest(),
                    "files": {
                        name: hashlib.sha256(payload).hexdigest()
                        for name, payload in vendor_members.items()
                    },
                }
            )
        )
        vendor_before = {
            str(file.relative_to(vendor)): (
                hashlib.sha256(file.read_bytes()).hexdigest(),
                file.stat().st_mode & 0o777,
            )
            for file in vendor.rglob("*")
            if file.is_file()
        }
        (root / "vendor-before.json").write_bytes(
            namespace["canonical_json_bytes"](vendor_before)
        )
        originals = {
            str(path.relative_to(workspace)): path.read_bytes()
            for path in workspace.rglob("*")
            if path.is_file()
        }
        (root / "workspace-before.json").write_bytes(
            namespace["canonical_json_bytes"](
                {
                    name: hashlib.sha256(body).hexdigest()
                    for name, body in originals.items()
                }
            )
        )
        with self.assertRaises(RuntimeError):
            command(
                "predecessor-package",
                [
                    cargo,
                    "package",
                    "--locked",
                    "--offline",
                    "--no-verify",
                    "--allow-dirty",
                    "-p",
                    "cigar-windows-ipc",
                    "-p",
                    "cigar-context",
                ],
            )
        self.assertEqual(records[-1]["exit_code"], 101)
        self.assertIn(
            b"cigar-windows-ipc", (logs / "predecessor-package.stderr").read_bytes()
        )
        helpers = [
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef)
            and n.name in ("require_package_vendor_directory", "package_native_sources")
        ]
        ns = dict(
            Path=Path,
            os=os,
            hashlib=hashlib,
            json=json,
            digest=lambda p: hashlib.sha256(p.read_bytes()).hexdigest(),
            context_native_sources=context_native_sources,
            evidence_workspace=evidence_workspace,
            ReleaseError=RuntimeError,
            canonical_json_bytes=namespace["canonical_json_bytes"],
        )
        exec(
            compile(ast.Module(body=helpers, type_ignores=[]), str(SOURCE), "exec"), ns
        )
        output = root / "output"
        output.mkdir()
        ns["package_native_sources"](
            command,
            cargo,
            workspace,
            root / "target",
            output,
            {"cigar-context": "0.15.0", "cigar-windows-ipc": "0.9.4"},
            vendor=vendor,
            allow_dirty=True,
        )
        adapter = root / "target/package/cigar-windows-ipc-0.9.4.crate"
        context = root / "target/package/cigar-context-0.15.0.crate"
        members = context_native_sources.read_archive(context, "cigar-context-0.15.0")
        published = tomllib.loads(members["Cargo.toml"].decode())["target"][
            "cfg(windows)"
        ]["dependencies"]["cigar-windows-ipc"]
        self.assertEqual(published["version"], "=0.9.4")
        self.assertNotIn("path", published)
        lock = tomllib.loads(members["Cargo.lock"].decode())
        row = next(row for row in lock["package"] if row["name"] == "cigar-windows-ipc")
        self.assertEqual(row["source"], context_native_sources.REGISTRY)
        self.assertEqual(
            row["checksum"], hashlib.sha256(adapter.read_bytes()).hexdigest()
        )
        receipt = json.loads((output / "package-source.json").read_bytes())
        self.assertEqual(receipt["adapter_archive_sha256"], row["checksum"])
        checksum = json.loads(
            (
                output / "package-vendor/cigar-windows-ipc-0.9.4/.cargo-checksum.json"
            ).read_bytes()
        )
        self.assertEqual(checksum["package"], row["checksum"])
        for name, sha in checksum["files"].items():
            self.assertEqual(
                hashlib.sha256(
                    (
                        output / "package-vendor/cigar-windows-ipc-0.9.4" / name
                    ).read_bytes()
                ).hexdigest(),
                sha,
            )
        self.assertEqual(
            originals,
            {
                str(path.relative_to(workspace)): path.read_bytes()
                for path in workspace.rglob("*")
                if path.is_file()
            },
        )
        vendor_after = {
            str(file.relative_to(vendor)): (
                hashlib.sha256(file.read_bytes()).hexdigest(),
                file.stat().st_mode & 0o777,
            )
            for file in vendor.rglob("*")
            if file.is_file()
        }
        self.assertEqual(vendor_before, vendor_after)
        (root / "vendor-after.json").write_bytes(
            namespace["canonical_json_bytes"](vendor_after)
        )
        self.assertEqual(set(receipt["vendor_files"]), set(vendor_before))
        for name, (sha, mode) in vendor_before.items():
            copied = output / "package-vendor" / name
            self.assertEqual(hashlib.sha256(copied.read_bytes()).hexdigest(), sha)
            self.assertEqual(copied.stat().st_mode & 0o777, mode)
            self.assertEqual(receipt["vendor_files"][name]["sha256"], sha)
        (root / "workspace-after.json").write_bytes(
            namespace["canonical_json_bytes"](
                {
                    str(path.relative_to(workspace)): hashlib.sha256(
                        path.read_bytes()
                    ).hexdigest()
                    for path in workspace.rglob("*")
                    if path.is_file()
                }
            )
        )
        commands_before = len(records)
        vendor.chmod(0o777)
        try:
            with self.assertRaises(evidence_workspace.EvidenceWorkspaceError):
                ns["package_native_sources"](
                    command,
                    cargo,
                    workspace,
                    root / "target",
                    output,
                    {"cigar-context": "0.15.0", "cigar-windows-ipc": "0.9.4"},
                    vendor=vendor,
                    allow_dirty=True,
                )
        finally:
            vendor.chmod(0o700)
        self.assertEqual(len(records), commands_before)
        root.chmod(0o777)
        try:
            with self.assertRaises(evidence_workspace.EvidenceWorkspaceError):
                ns["package_native_sources"](
                    command,
                    cargo,
                    workspace,
                    root / "target",
                    output,
                    {"cigar-context": "0.15.0", "cigar-windows-ipc": "0.9.4"},
                    vendor=vendor,
                    allow_dirty=True,
                )
        finally:
            root.chmod(0o700)
        self.assertEqual(len(records), commands_before)


if __name__ == "__main__":
    unittest.main()
