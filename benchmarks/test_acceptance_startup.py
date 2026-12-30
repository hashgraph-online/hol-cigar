"""Cold-import/discovery/OS compatibility contracts; no SDK/native acceptance."""
from __future__ import annotations

import ast
import ctypes
import hashlib
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import durable_acceptance as acceptance
import durable_acceptance_controller as controller
import process_observer as observer

ORIGINAL_SOURCE_NAMES = ('broker_endurance.py', 'broker_faults.py', 'broker_load.py', 'broker_load_actor.mjs', 'broker_load_actor.py', 'broker_soak.py', 'broker_storage.py', 'compact_copy_evidence.py', 'durable_acceptance.py', 'durable_acceptance_actor.mjs', 'durable_acceptance_actor.py', 'durable_acceptance_compaction.py', 'durable_acceptance_controller.py', 'durable_acceptance_fixture.py', 'durable_acceptance_phases.py', 'durable_acceptance_protocol.py', 'durable_acceptance_resources.py', 'durable_acceptance_rules.py', 'durable_acceptance_trust.py', 'durable_graph_phase.py', 'durable_graph_phase_actor.mjs', 'durable_graph_phase_actor.py', 'durable_graph_phase_fixture.py', 'durable_logical_write_evidence.py', 'durable_update_actor.mjs', 'durable_update_actor.py', 'durable_update_evidence.py', 'durable_update_ownership.py', 'durable_update_producer.py', 'durable_update_snapshot.py', 'endurance_clock_evidence.py', 'endurance_evidence.py', 'node_resources.mjs', 'shared_views.py', 'store_state_evidence.py')


class StartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global CONFIG, OUTPUT
        configuration = os.environ.get("STARTUP_FIXTURE_CONFIG")
        if configuration:
            CONFIG = json.loads(Path(configuration).read_bytes())
        else:
            temporary = tempfile.TemporaryDirectory(prefix="cigar-startup-unit-")
            cls.addClassCleanup(temporary.cleanup)
            executable = Path(sys.executable).resolve(strict=True)
            CONFIG = {"python": {"path": str(executable), "bytes": executable.stat().st_size,
                                 "sha256": hashlib.sha256(executable.read_bytes()).hexdigest()},
                      "output": str(Path(temporary.name).resolve(strict=True) / "receipts"),
                      "original_source_names": ORIGINAL_SOURCE_NAMES}
        OUTPUT = Path(CONFIG["output"])
        OUTPUT.mkdir(mode=0o700)

    def run_original(self, name, program, *arguments):
        directory = OUTPUT / name
        directory.mkdir(mode=0o700)
        executable = CONFIG["python"]["path"]
        argv = [executable, "-I", "-B", "-c", program, str(Path(__file__).resolve().parent), *arguments]
        with (directory / "stdout.log").open("xb") as stdout, (directory / "stderr.log").open("xb") as stderr:
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, start_new_session=True,
                                     env={"PATH": "/usr/bin:/bin", "LANG": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"})
            primary = None
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                primary = "OriginalChildDeadline"
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)
        bodies = {name: (directory / (name + ".log")).read_bytes() for name in ("stdout", "stderr")}
        record = {"argv": argv, "pid": child.pid, "returncode": child.returncode, "primary": primary,
                  "streams_joined": True, "stdio": {name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in bodies.items()}, "sdk_native_execution": False}
        (directory / "original-terminal.json").write_text(json.dumps(record, indent=2) + "\n")
        self.assertTrue(all(len(raw) <= 65536 for raw in bodies.values()))
        self.assertIsNone(primary)
        self.assertEqual(child.returncode, 0, bodies["stderr"].decode(errors="replace"))
        return child, json.loads(bodies["stdout"])

    def test_generic_binding_import_never_discovers_source_or_heavy_workloads(self):
        path = OUTPUT / "generic-input"
        path.write_bytes(b"known generic input")
        program = """import ast,json,pathlib,sys
sys.path.insert(0,sys.argv[1])
def refuse(*args,**kwargs):raise AssertionError('EagerSourceDiscovery')
ast.parse=refuse
import durable_acceptance
record=durable_acceptance.binding(pathlib.Path(sys.argv[2]))
assert not {'broker_endurance','broker_load','broker_soak','broker_storage','durable_update_evidence','durable_acceptance_rules','statistics','argparse','random'} & set(sys.modules)
print(json.dumps({'binding':record,'heavy_imports':False}))
"""
        _, record = self.run_original("generic", program, str(path))
        self.assertEqual(record["binding"]["sha256"], hashlib.sha256(b"known generic input").hexdigest())
        self.assertFalse(record["heavy_imports"])

    def test_resource_import_defers_rules_and_reducer_until_validation(self):
        program = """import json,sys
sys.path.insert(0,sys.argv[1])
import durable_acceptance_resources
assert not {'durable_acceptance_rules','durable_update_evidence','broker_endurance','broker_load','broker_soak','broker_storage','statistics','argparse','random'} & set(sys.modules)
print(json.dumps({'resource_available':callable(durable_acceptance_resources.monitor),'eager_reduction':False}))
"""
        _, record = self.run_original("resources-import", program)
        self.assertTrue(record["resource_available"])
        self.assertFalse(record["eager_reduction"])

    def test_light_observer_import_has_actual_original_process_birth_rss(self):
        program = """import json,os,sys
sys.path.insert(0,sys.argv[1])
import process_observer
assert not {'broker_endurance','broker_load','broker_soak','broker_storage','durable_acceptance'} & set(sys.modules)
observer=process_observer.ProcessObserver()
first,second=observer.sample(os.getpid()),observer.sample(os.getpid())
assert first['birth_id']==second['birth_id'] and first['rss_bytes']>0
print(json.dumps(first))
"""
        child, record = self.run_original("observer", program)
        self.assertEqual(record["pid"], child.pid)
        self.assertGreater(record["rss_bytes"], 0)
        invalid_observer = observer.ProcessObserver()
        with patch.object(invalid_observer, "birth", side_effect=AssertionError("invalid PID must not read OS identity")) as birth:
            with self.assertRaisesRegex(ValueError, "invalid observed PID"):
                invalid_observer.sample(0)
            birth.assert_not_called()

    def test_deferred_execution_rules_still_refuse_before_spawn_or_observation(self):
        import durable_acceptance_resources as resources
        specification = {"actor_pid": 1, "actor_executable": CONFIG["python"],
            "deadline_ns": 310000000000, "interval_ns": 100000000, "max_gap_ns": 5000000000,
            "max_records": 10000, "max_bytes": 33554432, "execution_registration": {},
            "pressure": {"output": str(OUTPUT / "unused-pressure"), "specification": {"timeout_ns": 1000000000}}}
        client_directory = OUTPUT / "refused-client"
        with patch("subprocess.Popen", side_effect=AssertionError("Refused registration must not spawn")) as spawn:
            with self.assertRaises(ValueError):
                resources.ResourceClient(client_directory, specification, python=CONFIG["python"]["path"])
            spawn.assert_not_called()
        self.assertFalse(client_directory.exists())
        monitor_directory = OUTPUT / "refused-monitor"
        monitor_directory.mkdir(mode=0o700)
        (monitor_directory / "monitor-config.json").write_bytes(json.dumps(specification).encode())
        with patch.object(resources, "ExecutableObserver", side_effect=AssertionError("Refused registration must not observe")) as identity:
            with self.assertRaises(ValueError):
                resources.monitor(monitor_directory)
            identity.assert_not_called()
        self.assertFalse((monitor_directory / "samples.jsonl").exists())

    def test_moved_os_bodies_and_encoding_are_exact_compatibility(self):
        self.assertEqual(ctypes.sizeof(observer.BsdInfo), 136)
        self.assertEqual(observer.BsdInfo.start_seconds.offset, 120)
        self.assertEqual(observer.BsdInfo.start_microseconds.offset, 128)
        self.assertEqual(ctypes.sizeof(observer.TaskInfo), 96)
        self.assertEqual(observer.encoded({"b": 2, "a": 1}), b'{"a":1,"b":2}\n')
        stat = "42 (name with ) parentheses) S " + "0 " * 18 + "12345"
        self.assertEqual(observer.linux_birth(stat, "boot", 42),
                         hashlib.sha256(b'["linux","boot",42,"12345"]\n').hexdigest())
        if "original_broker" not in CONFIG:
            return
        class AnnotationOnly(ast.NodeTransformer):
            def visit_arg(self, node):
                node.annotation = None
                return node

            def visit_FunctionDef(self, node):
                self.generic_visit(node)
                node.returns = None
                node.type_comment = None
                return node

        def nodes(path):
            tree = AnnotationOnly().visit(ast.parse(Path(path).read_bytes()))
            return {node.name: ast.dump(node, include_attributes=False) for node in tree.body if isinstance(node, (ast.ClassDef, ast.FunctionDef))}
        old = nodes(CONFIG["original_broker"])
        new = nodes(Path(observer.__file__))
        for name in ("BsdInfo", "TaskInfo", "linux_birth", "require"):
            self.assertEqual(new[name], old[name])
        self.assertEqual(new["encoded"], nodes(CONFIG["original_storage"])["encoded"])

        def observer_class(path):
            tree = AnnotationOnly().visit(ast.parse(Path(path).read_bytes()))
            return next(node for node in tree.body
                        if isinstance(node, ast.ClassDef) and node.name == "ProcessObserver")

        original = observer_class(CONFIG["original_broker"])
        current = observer_class(Path(observer.__file__))
        original_birth = next(node for node in original.body
                              if isinstance(node, ast.FunctionDef) and node.name == "birth")
        current_birth = next(node for node in current.body
                             if isinstance(node, ast.FunctionDef) and node.name == "birth")
        original_darwin, current_darwin = original_birth.body[0], current_birth.body[0]
        self.assertIsInstance(original_darwin, ast.If)
        self.assertIsInstance(current_darwin, ast.If)
        self.assertEqual(ast.dump(current_darwin.test), ast.dump(original_darwin.test))
        self.assertIsInstance(current_darwin.body[-1], ast.Return)
        self.assertEqual(ast.dump(current_darwin.body[-1]), ast.dump(original_darwin.body[-1]))
        # Only Darwin's failed-probe diagnostics intentionally changed. Their
        # single-call refusal and metadata semantics have separate behavior tests.
        # Compare every other method, signature, Linux branch and success digest
        # exactly to the original extraction without running or changing either.
        current_darwin.body = original_darwin.body
        self.assertEqual(ast.dump(current), ast.dump(original))

    def test_endurance_reexports_identical_os_objects(self):
        import broker_endurance
        self.assertIn("process_observer.py", broker_endurance.EXTRA_HARNESSES)
        for name in ("BsdInfo", "TaskInfo", "linux_birth", "ProcessObserver"):
            self.assertIs(getattr(broker_endurance, name), getattr(observer, name))
        self.assertEqual(broker_endurance.linux_birth("42 (name) S " + "0 " * 18 + "12345", "boot", 42),
                         observer.linux_birth("42 (name) S " + "0 " * 18 + "12345", "boot", 42))

    def test_full_discovery_retains_original_closure_and_new_observer(self):
        names = set(acceptance.preparation_sources())
        self.assertTrue(set(CONFIG["original_source_names"]).issubset(names))
        self.assertIn("process_observer.py", names)
        self.assertEqual({path.name for path in controller.runtime_sources()}, names)

    def test_lazy_import_peer_discovery_is_fresh_and_uncached(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "entry.py").write_text("def lazy():\n import peer\n")
            (root / "peer.py").write_text("value=1\n")
            with patch.object(acceptance, "__file__", str(root / "durable_acceptance.py")), patch.object(acceptance, "SOURCES", ("entry.py",)):
                self.assertEqual(acceptance.preparation_sources(), ("entry.py", "peer.py"))
                (root / "peer.py").write_text("def lazy():\n import added\n sidecar='sidecar.mjs'\n")
                (root / "added.py").write_text("value=2\n")
                (root / "sidecar.mjs").write_text("export const value=3;\n")
                self.assertEqual(acceptance.preparation_sources(), ("added.py", "entry.py", "peer.py", "sidecar.mjs"))

    def test_source_discovery_retains_size_and_symlink_refusals(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "entry.py").write_text("import peer\n")
            (root / "peer-target.py").write_text("value=1\n")
            (root / "peer.py").symlink_to(root / "peer-target.py")
            with patch.object(acceptance, "__file__", str(root / "durable_acceptance.py")):
                with self.assertRaisesRegex(ValueError, "BoundedPreparationSourceRequired"):
                    acceptance.source_names(("entry.py",))
                (root / "peer.py").unlink()
                (root / "peer.py").write_bytes(b"x" * (1024**2 + 1))
                with self.assertRaisesRegex(ValueError, "BoundedPreparationSourceRequired"):
                    acceptance.source_names(("entry.py",))
