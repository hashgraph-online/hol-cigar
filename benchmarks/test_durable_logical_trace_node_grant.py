"""Exercise the actual private Node actor's grant call without loading an SDK."""

import json
from pathlib import Path
import subprocess
import unittest
from benchmark_test_executables import node_executable


class NodeGrantWiringTests(unittest.TestCase):
    def test_actual_actor_uses_nested_limits_and_exact_view_once(self):
        result = subprocess.run(
            [node_executable(), str(Path(__file__).with_name("durable_logical_trace_actor.mjs")), "--grant-wiring-test"],
            input=b"",
            capture_output=True,
            timeout=10,
            check=True,
        )
        self.assertEqual(result.stderr, b"")
        value = json.loads(result.stdout)
        self.assertEqual(value["returned"], "synthetic-connection")
        self.assertEqual(value["calls"], [{"view": {"id": "trace-reader", "allowed_sources": ["docs", "notes"], "policy_revision": "trace-v1"}, "options": {"limits": {"max_proposal_documents": 8}}}])


if __name__ == "__main__":
    unittest.main()
