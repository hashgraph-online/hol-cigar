"""Opt-in SDK-free real original-process and fresh-validator regressions."""
from __future__ import annotations
import ast
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import time
from types import MethodType, SimpleNamespace
from typing import Any, cast
from unittest.mock import patch
import unittest
FIXTURES = Path(os.environ.get('CIGAR_OBSERVER_TEST_FIXTURES', str(Path(__file__).resolve().parent / 'observer_tests')))
RECORDS = Path(os.environ['CIGAR_OBSERVER_RECORDS']) if 'CIGAR_OBSERVER_RECORDS' in os.environ else Path(tempfile.mkdtemp(prefix='cigar-observer-tests-'))

def _load_dependencies():
    sys.path.insert(0, str(FIXTURES))
    from fixture_support import SOURCE_ROOT, close_resources, fixture, records, spawn_mode, write_private
    from compact_workflow_observer import Client, Frames, PROFILE, decode, encoded
    from durable_acceptance_fixture import expected_state
    return (SOURCE_ROOT, close_resources, fixture, records, spawn_mode, write_private, Client, Frames, PROFILE, decode, encoded, expected_state)
(SOURCE_ROOT, close_resources, fixture, records, spawn_mode, write_private, Client, Frames, PROFILE, decode, encoded, expected_state) = _load_dependencies()

class ObserverTests(unittest.TestCase):

    def setUp(self):
        records_root = RECORDS
        records_root.mkdir(mode=448, exist_ok=True)
        self.directory = Path(tempfile.mkdtemp(prefix='observer-case-', dir=records_root)).resolve(strict=True) / 'case'
        self.client = None
        self.resources = None

    def make(self, mode='production', production=False):
        entry = None if production else FIXTURES / 'benign_observer.py'
        (value, path, sha, resources) = fixture(self.directory, control=entry)
        assert resources is not None
        self.resources = resources
        self.addCleanup(close_resources, resources)
        (self.value, self.path, self.sha) = (value, path, sha)
        client = Client(value, path, sha, resources, spawn_mode(mode), self.directory)
        self.client = client
        self.addCleanup(client.abort)
        return client

    def test_real_original_lifetime_recipe_and_closing(self):
        client = self.make(production=True)
        state = client.request('state', {'applied': 0})
        self.assertEqual(state, expected_state(self.value['recipe'], self.value['domain'], 0))
        self.assertEqual(client.request('state', {'applied': 14}), expected_state(self.value['recipe'], self.value['domain'], 14))
        client.close()
        journal = records(self.resources)
        role = [r for r in journal if r.get('role') == 'protocol-512']
        self.assertEqual(sum((r['kind'] == 'start' for r in role)), 1)
        self.assertEqual(sum((r['kind'] == 'closing' for r in role)), 1)
        terminals = [r for r in role if r['kind'] == 'terminal']
        self.assertEqual(len(terminals), 1)
        self.assertEqual(terminals[0]['returncode'], 0)
        self.assertEqual(terminals[0]['birth_id'], client.identity['birth_id'])
        self.assertTrue(client.receipt['cleanup_complete'])
        with self.assertRaisesRegex(ValueError, 'StickyTerminal'):
            client.request('state', {'applied': 0})

    def test_config_byte_drift_second_request(self):
        client = self.make(production=True)
        client.request('state', {'applied': 0})
        self.path.write_bytes(self.path.read_bytes() + b' ')
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})
        self.assertIsNotNone(client.child.returncode)
        with self.assertRaisesRegex(ValueError, 'StickyTerminal'):
            client.request('state', {'applied': 0})

    def test_sdk_same_size_drift_second_request(self):
        client = self.make(production=True)
        client.request('state', {'applied': 0})
        entry = Path(self.value['sdk_inventory'][0]['path'])
        entry.write_bytes(b'X' * entry.stat().st_size)
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})

    def test_sdk_membership_drift_second_request(self):
        client = self.make(production=True)
        client.request('state', {'applied': 0})
        (Path(self.value['sdk_package']) / 'extra.txt').write_bytes(b'extra')
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})

    def test_archive_drift_second_request(self):
        client = self.make(production=True)
        client.request('state', {'applied': 0})
        Path(self.value['artifact']['path']).write_bytes(b'drift')
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})

    def test_source_member_drift_second_request(self):
        client = self.make(production=True)
        client.request('state', {'applied': 0})
        (self.directory / 'synthetic-source.txt').write_bytes(b'drift')
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})

    def test_bound_runtime_substitution_refused(self):
        (value, path, sha, resources) = fixture(self.directory)
        assert resources is not None
        self.resources = resources
        self.addCleanup(close_resources, resources)
        runtime = self.directory / 'synthetic-runtime-copy'
        runtime.write_bytes(Path(value['runtime']['path']).read_bytes())
        from durable_acceptance import binding
        value['runtime'] = binding(runtime)
        path.write_bytes(encoded(value))
        sha = binding(path)['sha256']
        client = Client(value, path, sha, resources, spawn_mode('production'), self.directory)
        self.addCleanup(client.abort)
        client.request('state', {'applied': 0})
        runtime.write_bytes(b'X' * runtime.stat().st_size)
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})

    def test_bad_ready_actual_original_cleanup(self):
        with self.assertRaisesRegex(ValueError, 'ReadyIdentity'):
            self.make('bad-ready')
        self.assertNotIn('protocol-512', self.resources.identities)

    def test_boolean_serial_cannot_match_integer_zero(self):
        client = self.make('bool-serial')
        with self.assertRaisesRegex(ValueError, 'IntegerTypes'):
            client.request('state', {'applied': 0})
        self.assertIsNotNone(client.child.returncode)

    def test_wrong_nonce_sticky_and_reaped(self):
        client = self.make('wrong-nonce')
        with self.assertRaisesRegex(ValueError, 'ResponseBinding'):
            client.request('state', {'applied': 0})
        self.assertIsNotNone(client.child.returncode)
        with self.assertRaisesRegex(ValueError, 'StickyTerminal'):
            client.request('state', {'applied': 0})

    def test_actual_output_cap(self):
        client = self.make('overflow')
        with self.assertRaisesRegex(ValueError, 'FrameBound'):
            client.request('state', {'applied': 0})
        self.assertLessEqual(len(client.frames.buffer), 4 * 1024 ** 2)
        self.assertIsNotNone(client.child.returncode)

    def test_actual_eof_sticky(self):
        client = self.make('eof')
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})
        self.assertIsNotNone(client.child.returncode)

    def test_original_operation_deadline(self):
        client = self.make('slow')
        with self.assertRaises(TimeoutError):
            client.request('state', {'applied': 0}, deadline=time.monotonic() + 0.05)
        self.assertIsNotNone(client.child.returncode)
        self.assertTrue(client.child.stdout.closed)

    def test_expired_original_deadline_sticky(self):
        client = self.make()
        with self.assertRaises(TimeoutError):
            client.request('state', {'applied': 0}, deadline=time.monotonic() - 1)
        self.assertIsNotNone(client.child.returncode)
        with self.assertRaisesRegex(ValueError, 'StickyTerminal'):
            client.request('state', {'applied': 0})

    def test_noncanonical_duplicate_fields_refused(self):
        with self.assertRaisesRegex(ValueError, 'CanonicalEnvelope'):
            decode(b'{"a":1,"a":2}\n')

    def test_server_order_refusal_real_original(self):
        client = self.make()
        raw = encoded({'schema': PROFILE, 'kind': 'request', 'serial': 2, 'nonce': 'a' * 64, 'deadline_ns': str(time.monotonic_ns() + 1000000000), 'request': {'config': str(self.path), 'config_sha256': self.sha, 'operation': 'state', 'arguments': {'applied': 0}}})
        client.frames.write(raw, time.monotonic() + 1)
        with self.assertRaises(EOFError):
            client.frames.read(time.monotonic() + 2)
        client.abort()
        self.assertIsNotNone(client.child.returncode)

    def test_server_replayed_nonce_real_original(self):
        client = self.make()
        client.request('state', {'applied': 0})
        nonce = client.receipt['requests'][0]['nonce']
        raw = encoded({'schema': PROFILE, 'kind': 'request', 'serial': 1, 'nonce': nonce, 'deadline_ns': str(time.monotonic_ns() + 1000000000), 'request': {'config': str(self.path), 'config_sha256': self.sha, 'operation': 'state', 'arguments': {'applied': 0}}})
        client.frames.write(raw, time.monotonic() + 1)
        with self.assertRaises(EOFError):
            client.frames.read(time.monotonic() + 2)
        client.abort()

    def test_large_result_refused_before_output(self):
        client = self.make('huge')
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})
        self.assertLessEqual(len(client.frames.buffer), 4 * 1024 ** 2)

    def test_actual_actor_caught_startup_failure_cannot_respawn(self):
        (value, path, sha, resources) = fixture(self.directory, control=FIXTURES / 'benign_observer.py')
        assert resources is not None
        self.resources = resources
        self.addCleanup(close_resources, resources)
        tree = ast.parse((SOURCE_ROOT / 'compact_workflow_python.py').read_bytes())
        node = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'protocol'))
        namespace = {'Any': Any, 'cast': cast}
        exec(compile(ast.Module(body=[node], type_ignores=[]), 'actual_actor_protocol', 'exec'), namespace)
        actor = SimpleNamespace(value=value, config_path=path, digest=sha, resources=resources, original_spawn=spawn_mode('bad-ready'), output=self.directory, result={'protocols': []})
        protocol = MethodType(namespace['protocol'], actor)
        with self.assertRaisesRegex(ValueError, 'ReadyIdentity'):
            protocol('state', {'applied': 0})
        with self.assertRaisesRegex(ValueError, 'StickyStartupFailure'):
            protocol('state', {'applied': 0})
        role = [r for r in records(resources) if r.get('role') == 'protocol-512']
        self.assertEqual(sum((r['kind'] == 'start' for r in role)), 1)
        self.assertEqual(sum((r['kind'] == 'terminal' for r in role)), 1)

    def test_valid_alternate_config_substitution_refused(self):
        client = self.make(production=True)
        client.request('state', {'applied': 0})
        alternative = self.directory / 'valid-alternative.json'
        write_private(alternative, self.path.read_bytes())
        self.assertEqual(alternative.stat().st_mode & 0o777, 0o600)
        from compact_workflow_control import config
        self.assertEqual(config(alternative, self.sha)['recipe'], self.value['recipe'])
        client.config_path = alternative
        with self.assertRaises(EOFError):
            client.request('state', {'applied': 0})

    def test_expired_buffered_frame_refused(self):
        (incoming, writer) = os.pipe()
        (reader, outgoing) = os.pipe()
        frames = Frames(incoming, outgoing)
        try:
            body = encoded({'status': 'fixture'})
            frames.buffer.extend(body)
            with patch('compact_workflow_observer.time.monotonic', return_value=100):
                with self.assertRaises(TimeoutError):
                    frames.read(99)
            self.assertEqual(bytes(frames.buffer), body)
        finally:
            frames.close()
            for fd in (incoming, writer, reader, outgoing):
                os.close(fd)

    def test_posix_profile_refuses_before_spawn(self):
        with patch('compact_workflow_observer.sys.platform', 'win32'):
            with self.assertRaisesRegex(ValueError, 'PlatformUnavailable'):
                Client({}, Path('/fixture'), '0' * 64, None, None, self.directory)

    def test_controller_profile_default_optin_and_unknown(self):
        tree = ast.parse((SOURCE_ROOT / 'compact_workflow.py').read_bytes())
        node = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'observer_case_config'))
        namespace = {'Any': Any, 'sys': sys}
        exec(compile(ast.Module(body=[node], type_ignores=[]), 'actual_controller_profile', 'exec'), namespace)
        select = namespace['observer_case_config']
        original = {'domain': 'fixture'}
        self.assertEqual(select({}, original), original)
        self.assertEqual(select({'observer_profile': PROFILE}, original), {**original, 'observer_profile': PROFILE})
        self.assertEqual(original, {'domain': 'fixture'})
        with self.assertRaisesRegex(ValueError, 'ProfileRequired'):
            select({'observer_profile': 'unknown'}, original)

    def test_actual_one_shot_gate_and_default_resource_controls(self):
        (value, path, sha, resources) = fixture(self.directory)
        assert resources is not None
        self.resources = resources
        self.addCleanup(close_resources, resources)
        from durable_acceptance_resources import publish
        gate = self.directory / 'one-shot.gate.json'
        child = subprocess.Popen([value['snapshot_python'], '-I', '-B', value['control'], '--protocol-gated', str(gate)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            identity = resources.register('protocol-0', child, value['snapshot_runtime'])
            publish(gate, {'pid': child.pid, 'parent_pid': os.getpid(), 'identity': identity, 'monitor_directory': str(resources.directory), 'role': 'protocol-0', 'completion_profile': 'compact-copy-maintenance-resume.v4'})
            (stdout, stderr) = child.communicate(encoded({'config': str(path), 'config_sha256': sha, 'operation': 'state', 'arguments': {'applied': 0}}), timeout=5)
            self.assertLessEqual(len(stdout), 4 * 1024 ** 2)
            self.assertLessEqual(len(stderr), 128 * 1024)
            (self.directory / 'one-shot.stdout').write_bytes(stdout)
            (self.directory / 'one-shot.stderr').write_bytes(stderr)
            self.assertEqual(child.returncode, 0, stderr.decode())
            resources.terminal('protocol-0', child)
            self.assertEqual(decode(stdout), expected_state(value['recipe'], value['domain'], 0))
        finally:
            if child.returncode is None:
                child.kill()
            child.wait(timeout=5)
            for stream in (child.stdin, child.stdout, child.stderr):
                stream.close()

    def test_profile_default_remains_one_shot(self):
        tree = ast.parse((SOURCE_ROOT / 'compact_workflow_python.py').read_bytes())
        protocol = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'protocol'))
        self.assertTrue(any((isinstance(n, ast.Constant) and n.value == '--protocol-gated' for n in ast.walk(protocol))))
        self.assertTrue(any((isinstance(n, ast.Constant) and n.value == PROFILE for n in ast.walk(protocol))))

    def test_observable_delayed_output_refuses_before_next_request(self):
        client = self.make('delayed-extra')
        client.request('state', {'applied': 0})
        time.sleep(0.15)
        with self.assertRaisesRegex(ValueError, 'IdleOutput'):
            client.request('state', {'applied': 14})
        self.assertEqual(client.serial, 1)
        self.assertEqual(len(client.receipt['requests']), 1)
        self.assertEqual((self.directory / 'fixture-dispatch.jsonl').read_bytes(), b'request\n')
        self.assertIsNotNone(client.child.returncode)

    def test_actual_preparation_and_controller_discover_new_peer(self):
        from durable_acceptance import preparation_sources
        from durable_acceptance_controller import runtime_sources
        names = set(preparation_sources())
        self.assertIn('compact_workflow_observer.py', names)
        self.assertIn('process_observer.py', names)
        self.assertEqual({path.name for path in runtime_sources()}, names)
        from test_acceptance_startup import ORIGINAL_SOURCE_NAMES
        checkpoint_and_provider_sources = """
            compact_workflow_observer.py durable_acceptance_checkpoint_contract.mjs
            durable_acceptance_checkpoint_contract.py durable_acceptance_storage_budget.py
            mixed_memory_resources.py node_sdk_resources.mjs process_observer.py
            provider_actor_gate.py provider_actor_replay.py provider_inventory.py
            provider_issuer.mjs provider_issuer.py provider_launch_transport.py provider_lineage.py
            provider_native_crypto.py provider_native_relay.py provider_node_first_init.mjs
            provider_node_first_init_delegate.py provider_node_protocol_actor.mjs
            provider_node_protocol_client.mjs provider_node_protocol_delegate.py provider_node_protocol_route.py
            provider_process.py provider_protocol_exchange.py provider_recorded_verify.mjs
            provider_role_admission.py provider_signed_bridge.py provider_study_compactor.py
            provider_study_first_init.py provider_study_ledger.py provider_study_protocol_client.mjs
            provider_study_protocol_client.py provider_study_protocol_delegate.py provider_study_protocol_replay.py
            provider_study_resource.py provider_study_resource_client.mjs provider_study_resource_client.py
            provider_study_resource_delegate.py provider_verify.mjs
        """.split()
        self.assertEqual(names, set(ORIGINAL_SOURCE_NAMES) | set(checkpoint_and_provider_sources))
    def test_actual_actor_final_disposal_reaps_after_exhausted_cleanup(self):
        client = self.make()
        original = client.child
        self.resources.begin_terminal("protocol-512", original)
        client.failure = "SyntheticExhaustedCleanup"
        client.abort(deadline=time.monotonic() - 1)
        self.assertFalse(client.receipt["cleanup_complete"])
        tree = ast.parse((SOURCE_ROOT / "compact_workflow_python.py").read_bytes())
        method = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "dispose_observer")
        self.assertTrue(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "dispose_observer" for final in ast.walk(tree) if isinstance(final, ast.Try) for statement in final.finalbody for node in ast.walk(statement)))
        namespace = {"time": time}
        exec(compile(ast.Module(body=[method], type_ignores=[]), "actual_actor_disposal", "exec"), namespace)
        actor = SimpleNamespace(observer=client, result={"status": "error", "error_class": "OriginalWorkflowFailure"})
        namespace["dispose_observer"](actor)
        self.assertEqual(actor.result["status"], "error")
        self.assertEqual(actor.result["error_class"], "OriginalWorkflowFailure")
        self.assertEqual(client.failure, "SyntheticExhaustedCleanup")
        self.assertFalse(actor.result["observer_cleanup_before_final_disposal"]["cleanup_complete"])
        self.assertTrue(actor.result["observer_cleanup_after_final_disposal"]["cleanup_complete"])
        self.assertIs(client.child, original)
        self.assertIsNotNone(original.returncode)
        self.assertEqual(client.serial, 0)
        self.assertTrue(all(stream.closed for stream in (original.stdin, original.stdout, original.stderr)))

if __name__ == '__main__':
    unittest.main()
