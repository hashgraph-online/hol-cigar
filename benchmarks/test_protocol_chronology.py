"""Diagnostic-only original-end and primary preservation regressions."""
from __future__ import annotations

import time
import os
import unittest
from unittest.mock import patch

import provider_protocol_exchange as protocol


class ProtocolChronologyTests(unittest.TestCase):
    def test_success_orders_actual_calls_without_renewal(self) -> None:
        trace = protocol.ProtocolChronology("root")
        end = time.monotonic() + 1
        calls: list[str] = []
        for label in ("derive", "observe-before", "authorize", "observe-after"):
            self.assertEqual(trace.run(label, end, lambda: calls.append(label)), None)
        self.assertEqual(calls, ["derive", "observe-before", "authorize", "observe-after"])
        self.assertEqual([row["b"] for row in trace.events], ["start", "finish"] * 4)
        self.assertEqual({row["e"] for row in trace.events}, {str(int(end * 10**9))})

    def test_original_deadline_failure_retains_last_started_and_primary(self) -> None:
        trace = protocol.ProtocolChronology("admit")
        end = time.monotonic() - 1
        primary = TimeoutError("private message must not enter trace")
        def rejected() -> None:
            raise primary
        with self.assertRaises(TimeoutError) as caught:
            trace.run("exchange", end, rejected)
        self.assertIs(caught.exception, primary)
        self.assertEqual([row["b"] for row in trace.events], ["start", "error"])
        self.assertNotIn("private", str(trace.receipt()))
        self.assertEqual({row["e"] for row in trace.events}, {str(int(end * 10**9))})

    def test_sink_failure_never_masks_operation_or_primary(self) -> None:
        def sink(raw: bytes, end: float) -> None:
            raise BrokenPipeError("private")
        trace = protocol.ProtocolChronology("open", sink)
        self.assertEqual(trace.run("actor", time.monotonic() + 1, lambda: 7), 7)
        primary = ValueError("original")
        def rejected() -> None:
            raise primary
        with self.assertRaises(ValueError) as caught:
            trace.run("lineage", time.monotonic() + 1, rejected)
        self.assertIs(caught.exception, primary)
        self.assertEqual(trace.secondary, ["BrokenPipeError"] * 4)

    def test_bound_and_expired_stderr_refusal(self) -> None:
        trace = protocol.ProtocolChronology("root")
        for _ in range(40):
            trace.event("derive", "start", time.monotonic() + 1)
        self.assertLessEqual(len(trace.events), 32)
        self.assertLessEqual(trace.bytes, 4096)
        with patch.object(os, "write") as write:
            with self.assertRaises(ValueError):
                protocol.protocol_stderr(b"@pc {}\n", time.monotonic() - 1)
            write.assert_not_called()
