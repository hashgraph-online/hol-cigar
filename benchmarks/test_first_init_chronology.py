from __future__ import annotations

import json
import os
import time
import unittest

import provider_study_first_init as first
import provider_node_first_init_delegate as delegate


class FirstInitChronologyTests(unittest.TestCase):
    def test_success_order_keeps_exact_original_end_and_return_value(self) -> None:
        end = time.monotonic() + 1
        trace = first.FirstInitChronology("admit")
        expected = object()
        self.assertIs(trace.run("worker", end, lambda: expected), expected)
        self.assertEqual([row["b"] for row in trace.events], ["start", "finish"])
        self.assertTrue(all(row["e"] == str(int(end * 10**9)) for row in trace.events))
        self.assertLessEqual(int(trace.events[0]["t"]), int(trace.events[1]["t"]))
        self.assertEqual(trace.secondary, [])
        reader, writer = os.pipe()
        saved = os.dup(2)
        try:
            os.dup2(writer, 2)
            pipe_trace = first.FirstInitChronology("admit", delegate.diagnostic_stderr)
            self.assertEqual(pipe_trace.run("worker", end, lambda: 1), 1)
        finally:
            os.dup2(saved, 2)
            os.close(saved)
            os.close(writer)
        try:
            os.set_blocking(reader, False)
            observed = os.read(reader, 4096)
        finally:
            os.close(reader)
        self.assertEqual(observed.count(b"@fi "), 2)
        self.assertLessEqual(len(observed), 4096)
        self.assertEqual(pipe_trace.secondary, [])

    def test_slow_original_deadline_keeps_last_started_and_same_primary(self) -> None:
        end = time.monotonic() + 0.020
        primary = TimeoutError("private payload must never appear")
        retained: list[bytes] = []
        def sink(raw: bytes, original_end: float) -> None:
            self.assertEqual(original_end, end)
            if json.loads(raw[4:])["b"] == "start":
                retained.append(raw)
            else:
                self.assertGreaterEqual(time.monotonic(), original_end)
                raise BlockingIOError()
        def original() -> None:
            time.sleep(max(0, end - time.monotonic()))
            raise primary
        trace = first.FirstInitChronology("admit", sink)
        with self.assertRaises(TimeoutError) as caught:
            trace.run("signature", end, original)
        self.assertIs(caught.exception, primary)
        self.assertEqual(len(retained), 1)
        self.assertEqual(json.loads(retained[0][4:])["b"], "start")
        self.assertEqual(trace.events[-1]["b"], "error")
        self.assertNotIn("private payload", str(trace.receipt()))
        self.assertEqual(trace.secondary, ["BlockingIOError"])

    def test_diagnostic_sink_failure_never_replaces_primary_or_operation(self) -> None:
        end = time.monotonic() + 1
        primary = ValueError("private message")
        calls: list[str] = []
        def broken(raw: bytes, original_end: float) -> None:
            raise OSError("private diagnostic details")
        def original() -> None:
            calls.append("original")
            raise primary
        trace = first.FirstInitChronology("root", broken)
        with self.assertRaises(ValueError) as caught:
            trace.run("authorize", end, original)
        self.assertIs(caught.exception, primary)
        self.assertEqual(calls, ["original"])
        self.assertEqual(trace.secondary, ["OSError", "OSError"])
        self.assertNotIn("private", str(trace.receipt()))

    def test_bounded_diagnostics_do_not_renew_end_or_retry_sink(self) -> None:
        end = time.monotonic() - 1
        calls: list[float] = []
        def sink(raw: bytes, original_end: float) -> None:
            calls.append(original_end)
        trace = first.FirstInitChronology("open", sink)
        for _ in range(24):
            self.assertEqual(trace.run("bootstrap", end, lambda: 7), 7)
        self.assertLessEqual(trace.bytes, 4096)
        self.assertLessEqual(len(trace.events), 32)
        self.assertEqual(len(calls), len(trace.events))
        self.assertTrue(all(value == end for value in calls))
        self.assertTrue(all(row["e"] == str(int(end * 10**9)) for row in trace.events))
        self.assertTrue(trace.secondary)
        with self.assertRaises(ValueError):
            delegate.diagnostic_stderr(b"@fi expired\n", end)
