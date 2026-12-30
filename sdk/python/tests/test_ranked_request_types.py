"""Additive ranked type compatibility; no native workers required."""

import unittest
from typing import Literal, Required, get_args, get_origin, get_type_hints
from unittest.mock import patch

import cigar_sdk
from cigar_sdk import (
    LocalContextClient,
    LocalContextError,
    LocalContextGraph,
    LocalContextRequest,
    LocalRankedContextRequest,
    context,
)
from cigar_sdk.broker import LocalContextClient as BrokerClient


class RankedRequestTypeTests(unittest.TestCase):
    def test_historical_type_fields_and_all_optional_keys_restored(self):
        expected = {
            "query",
            "max_tokens",
            "reserve_tokens",
            "required",
            "allowed",
            "semantic_candidates",
            "policy_revision",
            "max_candidates",
            "max_blocks",
            "graph_depth",
            "evidence_per_term",
            "excerpt_mode",
        }
        self.assertEqual(set(get_type_hints(LocalContextRequest)), expected)
        self.assertEqual(LocalContextRequest.__optional_keys__, expected)
        self.assertEqual(LocalContextRequest.__required_keys__, frozenset())

    def test_ranked_subtype_preserves_fields_with_required_opt_in(self):
        self.assertEqual(
            set(get_type_hints(LocalRankedContextRequest)),
            set(get_type_hints(LocalContextRequest)) | {"selection_policy"},
        )
        self.assertEqual(LocalRankedContextRequest.__required_keys__, {"selection_policy"})
        self.assertEqual(LocalRankedContextRequest.__optional_keys__, LocalContextRequest.__optional_keys__)

    def test_literal_matches_core_and_required_wrapper(self):
        policy = get_type_hints(LocalRankedContextRequest, include_extras=True)["selection_policy"]
        self.assertIs(get_origin(policy), Required)
        literal = get_args(policy)[0]
        self.assertIs(get_origin(literal), Literal)
        self.assertEqual(get_args(literal), ("legacy", "ranked"))

    def test_new_type_is_public_lazy_binding_and_all_export(self):
        from cigar_sdk.context_types import LocalRankedContextRequest as direct

        self.assertIs(LocalRankedContextRequest, direct)
        self.assertIn("LocalRankedContextRequest", cigar_sdk.__all__)
        self.assertIn("LocalRankedContextRequest", dir(cigar_sdk))

    def test_compile_signatures_keep_historical_request_type(self):
        for method in [LocalContextGraph.compile, LocalContextClient.compile, context.LocalContextView.compile]:
            self.assertIs(get_type_hints(method)["request"], LocalContextRequest)

    def test_ranked_only_consumers_use_additive_type(self):
        self.assertIs(get_type_hints(LocalContextGraph.explain_ranked)["request"], LocalRankedContextRequest)
        self.assertIs(get_type_hints(BrokerClient.compile_ranked_checked)["request"], LocalRankedContextRequest)

    def test_ranked_opt_in_still_refuses_unsupported_worker_before_dispatch(self):
        graph = object.__new__(LocalContextGraph)
        request: LocalRankedContextRequest = {"selection_policy": "ranked", "query": "synthetic"}
        with (
            patch.object(graph, "capabilities", return_value={"features": []}),
            patch.object(context._WorkerChannel, "_call") as dispatch,
        ):
            with self.assertRaises(LocalContextError) as error:
                graph._call({"op": "compile", "request": request})
        self.assertEqual(error.exception.code, "IncompatibleWorker")
        dispatch.assert_not_called()

    def test_supported_ranked_request_identity_preserved(self):
        graph = object.__new__(LocalContextGraph)
        request: LocalRankedContextRequest = {"selection_policy": "ranked", "query": "synthetic"}
        command = {"op": "compile", "request": request}
        marker = object()
        with (
            patch.object(graph, "capabilities", return_value={"features": ["selection_policy.ranked.v1"]}),
            patch.object(context._WorkerChannel, "_call", return_value=marker) as dispatch,
        ):
            self.assertIs(graph._call(command), marker)
        self.assertIs(dispatch.call_args.args[0], command)
        self.assertEqual(request, {"selection_policy": "ranked", "query": "synthetic"})
