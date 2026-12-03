"""Actual capsule/monitor components; no signed-admission or full-study claim."""
from __future__ import annotations
import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from typing import Any
import unittest

import provider_study_protocol_client as subject
from benchmark_test_executables import kernel_python_executable
from durable_acceptance_resources import ExecutableObserver, ResourceClient, publish


def pin(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class StudyProtocolClosingLifetimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="cigar-protocol-close-")).resolve()
        self.python = pin(Path(kernel_python_executable()))
        self.children: list[subprocess.Popen[bytes]] = []
        self.monitors: list[ResourceClient] = []
        self.streams: list[Any] = []
        self.helper = self.root / "delivered-helper.py"
        self.helper.write_bytes(Path(subject.__file__).read_bytes())
        self.helper.chmod(0o600)
        self.helper_pin = pin(self.helper)

    def tearDown(self) -> None:
        errors = []
        for child in self.children:
            try:
                if child.returncode is None:
                    child.kill()
                    child.wait(timeout=5)
                if child.stdin is not None:
                    child.stdin.close()
            except BaseException as error:
                errors.append(type(error).__name__)
        for monitor in self.monitors:
            try:
                monitor.close()
            except BaseException as error:
                errors.append(type(error).__name__)
                if monitor.process.returncode is None:
                    monitor.process.kill()
                    monitor.process.wait(timeout=5)
            finally:
                monitor.stdout.close()
                monitor.stderr.close()
        for stream in self.streams:
            stream.close()
        publish(self.root / "owned-component-terminals.json", {
            "children": [{"pid": c.pid, "returncode": c.returncode} for c in self.children],
            "monitors": [{"pid": m.process.pid, "returncode": m.process.returncode} for m in self.monitors],
            "cleanup_errors": errors, "release_qualified": False}, private=True)
        self.assertEqual(errors, [])
        # Fixtures and raw streams are retained, not removed on success/failure.

    def monitor(self) -> ResourceClient:
        # The actual monitor READY response requires a pressure timeout contract.
        # This private synthetic fixture never issues pressure-start or allocates.
        pressure_root = self.root / "pressure-fixture"
        pressure_root.mkdir(mode=0o700)
        marker = pressure_root / ".cigar-owned-volume.json"
        publish(marker, {"schema": "cigar.owned-pressure-volume.v1", "exclusive": True,
            "purpose": "durable-acceptance"}, private=True)
        stats = os.statvfs(pressure_root)
        capacity = stats.f_blocks * stats.f_frsize
        pressure_specification = {"root": str(pressure_root), "device": pressure_root.stat().st_dev,
            "marker": pin(marker), "capacity_min_bytes": capacity, "capacity_max_bytes": capacity,
            "reserve_bytes": 4096, "remaining_growth_bytes": 4096, "allocation_bytes": 16384,
            "chunk_bytes": 4096, "max_files": 1, "timeout_ns": 1_000_000_000,
            "available_min_bytes": 1, "available_max_bytes": capacity, "max_samples": 100}
        specification = {"interval_ns": 10_000_000, "max_gap_ns": 5_000_000_000,
            "max_records": 10000, "max_bytes": 2 * 1024 * 1024, "deadline_ns": 30_000_000_000,
            "pressure": {"specification": pressure_specification, "output": str(self.root / "pressure-output")},
            "actor_pid": os.getpid(), "actor_executable": self.python}
        monitor = ResourceClient(self.root / "monitor", specification,
                                 python=self.python["path"], private_controls=True)
        self.monitors.append(monitor)
        self.assertEqual(set(pressure_root.iterdir()), {marker})
        self.assertFalse((self.root / "pressure-output").exists())
        return monitor

    def start(self, body: str = "pass", monitor: ResourceClient | None = None,
              *, tamper: bool = False) -> tuple[subprocess.Popen[bytes], Path, dict[str, Any]]:
        source = self.root / "tiny-protocol.py"
        source.write_text("import sys\nfrom pathlib import Path\nsys.path.insert(0," + repr(str(Path(subject.__file__).parent)) + ")\ndef main():\n " + body + "\n", encoding="ascii")
        source.chmod(0o600)
        command = subject.registered_command(self.python, pin(source), "--observe",
            str(time.monotonic_ns() + 5_000_000_000), closing_source=self.helper_pin)
        stdout = (self.root / "protocol.stdout").open("xb")
        stderr = (self.root / "protocol.stderr").open("xb")
        self.streams.extend((stdout, stderr))
        child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr)
        self.children.append(child)
        identity = (ExecutableObserver().identify(child.pid, self.python) if monitor is None
                    else monitor.register("protocol-0", child, self.python))
        directory = self.root / "manual-monitor" if monitor is None else monitor.directory
        if monitor is None:
            directory.mkdir(mode=0o700)
        helper = self.helper.read_bytes()
        if tamper:
            helper = b"#" + helper[1:]
        packet = {"input_base64": "", "source_base64": base64.b64encode(source.read_bytes()).decode("ascii"),
            "closing_source_base64": base64.b64encode(helper).decode("ascii"),
            "closing": {"pid": child.pid, "parent_pid": os.getpid(), "identity": identity,
                "monitor_directory": str(directory), "role": "protocol-0", "completion_profile": subject.CLOSING_PROFILE}}
        raw = (json.dumps(packet, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        (self.root / "original-capsule.raw").write_bytes(raw)
        (self.root / "original-capsule.raw").chmod(0o600)
        assert child.stdin is not None
        child.stdin.write(raw)
        child.stdin.close()
        return child, directory, identity

    def ending(self, directory: Path) -> dict[str, Any]:
        path = directory / "protocol-0.ending.json"
        end = time.monotonic() + 5
        while not path.exists():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.005)
        value: object = json.loads(path.read_bytes())
        if not isinstance(value, dict):
            raise ValueError("OriginalClosingObjectRequired")
        return value

    def test_actual_child_stays_alive_until_exact_ack(self) -> None:
        child, directory, identity = self.start()
        ending = self.ending(directory)
        self.assertEqual(ending["birth_id"], identity["birth_id"])
        self.assertIsNone(os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT))
        self.assertFalse((directory / "protocol-0.ending-observed.json").exists())
        publish(directory / "protocol-0.ending-observed.json", {**ending, "closing_recorded": True}, private=True)
        self.assertEqual(child.wait(timeout=5), 0)

    def test_actual_monitor_closing_precedes_original_terminal(self) -> None:
        monitor = self.monitor()
        child, directory, identity = self.start(monitor=monitor)
        self.assertEqual(child.wait(timeout=10), 0)
        errors: list[str] = []
        subject.dispose_original_protocol(child, resources=monitor, role="protocol-0",
            original_identity=identity, cleanup_end=time.monotonic() + 5, cleanup_errors=errors)
        self.assertEqual(errors, [])
        self.assertEqual(json.loads((directory / "monitor-config.json").read_bytes())["private_control_profile"], "cigar.development-private-resource-controls.v1")
        for control_path in (directory / "monitor-config.json", directory / "protocol-0.ending-observed.json", *directory.glob("request-*.json")):
            self.assertEqual(control_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(control_path.stat().st_uid, os.getuid())
        rows = [json.loads(line) for line in (directory / "samples.jsonl").read_text().splitlines()]
        selected = [row for row in rows if row.get("role") == "protocol-0"]
        self.assertGreaterEqual(len(selected), 3)
        self.assertEqual([selected[0]["kind"], selected[1]["kind"], selected[-1]["kind"]], ["start", "closing", "terminal"])
        self.assertIs(selected[1]["terminal"], False)
        closing_ns = int(selected[1]["monotonic_ns"])
        terminal_ns = int(selected[-1]["monotonic_ns"])
        previous_ns = closing_ns
        for grace in selected[2:-1]:
            self.assertEqual(grace["kind"], "closing-missing-observation")
            self.assertIs(grace["terminal"], False)
            if "birth_id" in grace:
                self.assertEqual(grace["birth_id"], selected[0]["birth_id"])
            observed_ns = int(grace["monotonic_ns"])
            self.assertLessEqual(previous_ns, observed_ns)
            self.assertLessEqual(closing_ns, observed_ns)
            self.assertLessEqual(observed_ns, closing_ns + 5_000_000_000)
            self.assertLessEqual(observed_ns, terminal_ns)
            previous_ns = observed_ns
        self.assertEqual(selected[-1]["returncode"], child.returncode)
        self.assertEqual(selected[0]["birth_id"], selected[-1]["birth_id"])
        self.assertLessEqual(int(selected[1]["monotonic_ns"]), int(selected[-1]["monotonic_ns"]))

    def test_missing_ack_retains_original_primary_and_finite_end(self) -> None:
        started = time.monotonic()
        child, directory, _ = self.start("raise ValueError('OriginalComponentPrimary')")
        ending = self.ending(directory)
        self.assertEqual(child.wait(timeout=8), 1)
        self.assertLess(time.monotonic() - started, 10)
        self.assertLess(int(ending["cleanup_deadline_ns"]), time.monotonic_ns())
        self.assertIn(b"OriginalComponentPrimary", (self.root / "protocol.stderr").read_bytes())
        self.assertFalse((directory / "protocol-0.ending-observed.json").exists())

    def test_refused_original_child_closing_before_kill_and_wait(self) -> None:
        monitor = self.monitor()
        stdout = (self.root / "refused.stdout").open("xb")
        stderr = (self.root / "refused.stderr").open("xb")
        self.streams.extend((stdout, stderr))
        child = subprocess.Popen([self.python["path"], "-I", "-B", "-c", "import sys;sys.stdin.buffer.read()"],
                                 stdin=subprocess.PIPE, stdout=stdout, stderr=stderr)
        self.children.append(child)
        identity = monitor.register("protocol-0", child, self.python)
        errors: list[str] = []
        subject.dispose_original_protocol(child, resources=monitor, role="protocol-0",
            original_identity=identity, cleanup_end=time.monotonic() + 5, cleanup_errors=errors)
        self.assertEqual(errors, [])
        self.assertEqual(child.returncode, -9)
        rows = [json.loads(line) for line in (monitor.directory / "samples.jsonl").read_text().splitlines()]
        selected = [row for row in rows if row.get("role") == "protocol-0"]
        self.assertEqual([row["kind"] for row in selected], ["start", "closing", "terminal"])
        self.assertEqual(selected[-1]["returncode"], -9)
        self.assertEqual((self.root / "refused.stdout").stat().st_size, 0)

    def test_helper_tamper_refused_before_main_effect(self) -> None:
        effect = self.root / "main-effect"
        child, directory, _ = self.start("Path(" + repr(str(effect)) + ").write_text('effect')", tamper=True)
        self.assertEqual(child.wait(timeout=5), 1)
        self.assertFalse(effect.exists())
        self.assertFalse((directory / "protocol-0.ending.json").exists())

    def test_late_helper_mutation_cannot_replace_delivered_bytes(self) -> None:
        child, directory, _ = self.start("Path(" + repr(str(self.helper)) + ").write_text('raise RuntimeError(\"mutable helper executed\")')")
        ending = self.ending(directory)
        self.assertNotEqual(pin(self.helper), self.helper_pin)
        publish(directory / "protocol-0.ending-observed.json", {**ending, "closing_recorded": True}, private=True)
        self.assertEqual(child.wait(timeout=5), 0)

    def test_node_legacy_command_and_header_shape_unchanged(self) -> None:
        source = {"path": str(Path(subject.__file__).with_name("durable_acceptance_protocol.py")), "bytes": 1, "sha256": "a" * 64}
        end = "999999999999999999"
        command = subject.registered_command(self.python, source, "--observe", end)
        self.assertEqual(command, [self.python["path"], "-I", "-B", "-c", subject.LEGACY_LOADER,
            source["path"], source["sha256"], "--observe", end])
        self.assertEqual(len(command), 9)
        packet = {"input_base64": "", "source_base64": ""}
        self.assertEqual(set(packet), {"input_base64", "source_base64"})

        # Freeze the unchanged default command's actual executable capsule,
        # rather than the whole deliberately changed opt-in Node study module.
        self.assertEqual(hashlib.sha256(subject.LEGACY_LOADER.encode("ascii")).hexdigest(),
                         "b33f19b7b53017ecb8ccbc63239dd9024ba881ef78244870f858e4c5215b525d")
        wrapper = ast.parse(command[4])
        call = wrapper.body[0]
        assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call)
        decoded = ast.literal_eval(call.value.args[0])
        program = ast.parse(decoded)
        closed_headers = [node.comparators[0] for node in ast.walk(program)
                          if isinstance(node, ast.Compare) and isinstance(node.left, ast.Call)
                          and isinstance(node.left.func, ast.Name) and node.left.func.id == "set"
                          and isinstance(node.comparators[0], ast.Set)]
        self.assertEqual([ast.literal_eval(node) for node in closed_headers], [{"input_base64", "source_base64"}])

    def test_decoded_helper_argv_bound_before_source_or_reset(self) -> None:
        wrapper = ast.parse(subject.LOADER)
        call = wrapper.body[0]
        assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call)
        decoded = ast.literal_eval(call.value.args[0])
        program = ast.parse(decoded)
        assignments = {}
        resets = []
        executions = []
        for index, row in enumerate(program.body):
            if isinstance(row, ast.Assign):
                for target in row.targets:
                    if isinstance(target, ast.Name):
                        assignments[target.id] = (index, row.value)
                    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "sys" and target.attr == "argv":
                        resets.append(index)
            if isinstance(row, ast.Expr) and isinstance(row.value, ast.Call) and isinstance(row.value.func, ast.Name) and row.value.func.id == "exec":
                executions.append(index)
        self.assertEqual(len(resets), 1)
        self.assertGreaterEqual(len(executions), 2)
        for name, expected in (("cp", "Path(sys.argv[5])"), ("ch", "sys.argv[6]")):
            index, expression = assignments[name]
            self.assertEqual(ast.dump(expression), ast.dump(ast.parse(expected, mode="eval").body))
            self.assertLess(index, resets[0])
            self.assertLess(index, min(executions))
        self.assertEqual(hashlib.sha256(subject.LEGACY_LOADER.encode("ascii")).hexdigest(), 'b33f19b7b53017ecb8ccbc63239dd9024ba881ef78244870f858e4c5215b525d')
