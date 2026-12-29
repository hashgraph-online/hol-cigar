import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

P = Path(__file__).with_name('installed_node_allocation_diagnostic.py')
spec = importlib.util.spec_from_file_location('allocation_tool', P)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

class PublicPreparationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.options = {'output': self.root / 'fresh', 'node': self.root / 'node',
                        'python_sdk': self.root / 'python', 'reference_sdk': self.root / 'reference' / 'context-api.js',
                        'candidate_sdk': self.root / 'candidate' / 'context-api.js', 'worker': self.root / 'worker',
                        'phase_cycles': [2, 2], 'sample_every': 1, 'driver_seconds': 110, 'outer_seconds': 120}
        for name in ('python', 'reference', 'candidate'):
            (self.root / name).mkdir()
        for name in ('node', 'worker', 'python/module.py', 'reference/context-api.js', 'candidate/context-api.js'):
            (self.root / name).write_text('public synthetic fixture\n')

    def test_prepare_complete_portable_helper_closure_without_children(self):
        with patch.object(tool._BundledCollector, 'exec_module', side_effect=AssertionError('ChildMustNotStart')):
            row = tool.prepare(**self.options)
        plan = json.loads(Path(row['path']).read_bytes())
        self.assertEqual(plan['phase_cycles'], [2, 2])
        self.assertFalse(plan['profiler'])
        self.assertFalse(plan['forced_gc'])
        self.assertEqual(len({p['path'] for p in plan['inputs']}), len(plan['inputs']))
        for name in tool.HELPERS:
            self.assertTrue((self.options['output'] / name).is_file())
        self.assertEqual(hashlib.sha256(Path(row['path']).read_bytes()).hexdigest(), row['sha256'])

    def test_occupied_output_refuses_without_modification(self):
        self.options['output'].mkdir()
        marker = self.options['output'] / 'marker'
        marker.write_text('unchanged')
        with self.assertRaisesRegex(ValueError, 'ExclusiveDiagnosticOutputRequired'):
            tool.prepare(**self.options)
        self.assertEqual(marker.read_text(), 'unchanged')

    def test_artifact_symlink_refuses_before_output_creation(self):
        (self.root / 'python' / 'alias').symlink_to(self.root / 'node')
        with self.assertRaisesRegex(ValueError, 'CanonicalArtifactRequired'):
            tool.prepare(**self.options)
        self.assertFalse(self.options['output'].exists())

    def test_tampered_plan_refuses_before_collector_execution(self):
        row = tool.prepare(**self.options)
        path = Path(row['path'])
        path.write_bytes(path.read_bytes() + b' ')
        with patch('builtins.exec', side_effect=AssertionError('CollectorMustNotStart')), self.assertRaisesRegex(ValueError, 'DiagnosticPinDrift'):
            tool.execute(path, row['sha256'])

    def test_tampered_helper_refuses_before_collector_execution(self):
        row = tool.prepare(**self.options)
        (self.options['output'] / 'allocation-actor.mjs').write_text('throw Error("tampered")')
        with patch('builtins.exec', side_effect=AssertionError('CollectorMustNotStart')), self.assertRaisesRegex(ValueError, 'DiagnosticPinDrift'):
            tool.execute(Path(row['path']), row['sha256'])

    def test_plan_cannot_repin_an_altered_bundled_helper(self):
        row = tool.prepare(**self.options)
        path = Path(row["path"])
        plan = json.loads(path.read_bytes())
        helper = path.parent / "collect.py"
        helper.write_text("# changed fixture\n")
        for entry in plan["inputs"]:
            if entry["path"] == str(helper):
                entry.update(tool.pin(helper))
        path.write_text(json.dumps(plan))
        with patch.object(tool._BundledCollector, "exec_module") as start:
            with self.assertRaisesRegex(ValueError, "BundledDiagnosticHelpersRequired"):
                tool.execute(path, tool.pin(path)["sha256"])
            start.assert_not_called()

    def test_invalid_bounds_refuse_before_output_creation(self):
        for value in ([True], [86401], []):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'DiagnosticCyclesBound'):
                tool.prepare(**{**self.options, 'phase_cycles': value})
        self.assertFalse(self.options['output'].exists())

    def test_duplicate_json_keys_refuse(self):
        with self.assertRaisesRegex(ValueError, 'DuplicateDiagnosticKey'):
            tool.strict_json(b'{"cycles":1,"cycles":2}')

if __name__ == '__main__':
    unittest.main()
