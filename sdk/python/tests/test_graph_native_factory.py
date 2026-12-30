"""Public graph factory contract using injected channel/handshake ownership only."""
from __future__ import annotations

import inspect
import unittest
from pathlib import Path
from unittest.mock import patch

from cigar_sdk import LocalContextError, LocalContextGraph, context


class GraphNativeFactoryTests(unittest.TestCase):
    def setUp(self):
        self.launches = []
        self.commands = []
        self.closed = []
        self.hello = {'protocol': context.LOCAL_CONTEXT_PROTOCOL,
                      'core_version': context.LOCAL_CONTEXT_CORE_VERSION,
                      'max_frame_bytes': context._MAX_FRAME,
                      'max_response_bytes': context._MAX_RESPONSE,
                      'capabilities': ['context_views.v1', 'context_views.v1']}
        def initialize(owner, worker, timeout, arguments, native_admission=None):
            self.launches.append((owner, worker, timeout, arguments, native_admission))
        def call(owner, command):
            self.commands.append((owner, command))
            return self.hello
        for patcher in [patch.object(context._WorkerChannel, '__init__', initialize),
                        patch.object(LocalContextGraph, '_call', call),
                        patch.object(LocalContextGraph, 'close', lambda owner: self.closed.append(owner))]:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_constructor_retains_legacy_signature(self):
        signature = inspect.signature(LocalContextGraph.__init__)
        self.assertEqual(list(signature.parameters), ['self', 'domain', 'limits', 'worker_path', 'timeout'])
        self.assertEqual(signature.parameters['timeout'].default, 30.0)
        self.assertEqual(signature.parameters['limits'].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(signature.parameters['worker_path'].default, None)

    def test_default_constructor_uses_shared_unadmitted_channel(self):
        graph = LocalContextGraph('fixture')
        self.assertEqual(self.launches, [(graph, None, 30.0, (), None)])
        self.assertEqual(self.commands, [(graph, {'op': 'init', 'domain': 'fixture', 'limits': {}})])
        self.assertTrue(graph._supports_views)
        self.assertEqual(graph._worker_features, ('context_views.v1',))

    def test_factory_forwards_exact_options_and_returns_graph(self):
        config, limits, worker = {}, {'max_documents': 2}, Path('/synthetic/worker')
        graph = LocalContextGraph.create_with_native_admission('fixture', native_admission=config,
                  limits=limits, worker_path=worker, timeout=0.5)
        self.assertEqual(self.launches, [(graph, worker, 0.5, (), config)])
        self.assertIs(self.launches[0][4], config)
        self.assertIs(self.commands[0][1]['limits'], limits)
        self.assertEqual(self.closed, [])

    def test_factory_defaults_and_subclass_return(self):
        class Subgraph(LocalContextGraph):
            pass
        graph = Subgraph.create_with_native_admission('fixture', native_admission={})
        self.assertIs(type(graph), Subgraph)
        self.assertEqual(self.launches[0][1:4], (None, 30.0, ()))

    def test_factory_refuses_missing_none_and_non_dict_before_launch(self):
        with self.assertRaises(TypeError):
            LocalContextGraph.create_with_native_admission('fixture')
        for value in [None, [], 1, True, 'private', object()]:
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(LocalContextError) as error:
                    LocalContextGraph.create_with_native_admission('fixture', native_admission=value)
                self.assertEqual(error.exception.code, 'InvalidInput')
        self.assertEqual(self.launches, [])

    def test_old_constructor_refuses_admission_keyword(self):
        with self.assertRaises(TypeError):
            LocalContextGraph('fixture', native_admission={})
        self.assertEqual(self.launches, [])

    def test_factory_incompatible_hello_closes_acquired_channel(self):
        self.hello = {}
        with self.assertRaises(LocalContextError) as error:
            LocalContextGraph.create_with_native_admission('fixture', native_admission={})
        self.assertEqual(error.exception.code, 'IncompatibleWorker')
        self.assertEqual(self.closed, [self.launches[0][0]])

    def test_factory_invalid_capabilities_closes_acquired_channel(self):
        self.hello['capabilities'] = [False]
        with self.assertRaises(LocalContextError) as error:
            LocalContextGraph.create_with_native_admission('fixture', native_admission={})
        self.assertEqual(error.exception.code, 'IncompatibleWorker')
        self.assertEqual(self.closed, [self.launches[0][0]])

    def test_factory_init_exception_identity_preserved_and_closed(self):
        primary = LookupError('synthetic')
        with patch.object(LocalContextGraph, '_call', side_effect=primary):
            with self.assertRaises(LookupError) as error:
                LocalContextGraph.create_with_native_admission('fixture', native_admission={})
        self.assertIs(error.exception, primary)
        self.assertEqual(self.closed, [self.launches[0][0]])

    def test_channel_failure_not_retried_or_double_closed(self):
        primary = RuntimeError('synthetic')
        with patch.object(context._WorkerChannel, '__init__', side_effect=primary) as initialize:
            with self.assertRaises(RuntimeError) as error:
                LocalContextGraph.create_with_native_admission('fixture', native_admission={})
        self.assertIs(error.exception, primary)
        self.assertEqual(initialize.call_count, 1)
        self.assertEqual(self.closed, [])
