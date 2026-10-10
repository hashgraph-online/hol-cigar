"""Synthetic refusal vectors and real journal replay; no endurance qualification."""
import hashlib
import json
import queue
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import broker_endurance as producer
import mixed_memory_resources as resources
from broker_soak import Journal, Soak


def reply(pid, available=True):
    return {"status": "ok", "resources": {
        "schema": "cigar.node-resources.v1", "pid": pid, "runtime": "v24.19.0", "monotonic_ms": 100.5,
        "memory_bytes": {"rss": 4096, "heapTotal": 2048, "heapUsed": 1024, "external": 64, "arrayBuffers": 32},
        "heap": {"used_heap_size": 1024, "total_heap_size": 2048, "total_physical_size": 2048, "malloced_memory": 32},
        "active_resources": {"PipeWrap": 2}, "harness": {"tickets": 1, "contexts": 2, "rendered_bytes": 43},
        "array_buffers_included_in_external": True}, "sdk": {
        "schema": "cigar.sdk-resource-diagnostic.v1", "status": "observed" if available else "unavailable",
        "pending": 0 if available else None, "max_pending": 8 if available else None,
        "cleanup_failures": 0 if available else None,
        "transport_ownership": {"status": "unobserved", "sockets": None, "listeners": None, "timers": None}}}


def actors():
    result = []
    for i in range(12):
        actor = SimpleNamespace(hello={"runtime": "node" if i % 2 else "python"},
                                process=SimpleNamespace(pid=100+i, poll=lambda: None),
                                replies=queue.Queue(maxsize=1), send=Mock())
        if i % 2:
            actor.replies.put(reply(100+i, available=i != 1))
        result.append(actor)
    return result


def observation(index, elapsed):
    return {"schema": "cigar.mixed-memory-resource-observation.v1", "kind": "resources",
        "sample": index, "elapsed_seconds": elapsed, "original_start_monotonic": 1000+elapsed,
        "original_end_monotonic": 1005+elapsed, "finished_monotonic": 1001+elapsed,
        "actors": [{"agent": i, "pid": 100+i, "reply": reply(100+i, i != 1)} for i in range(1, 12, 2)],
        "failure_class": None, "release_qualified": False}


class ResourceTests(unittest.TestCase):
    def test_real_default_acceptance_configuration_remains_unchanged(self):
        for study, duration in (("uninterrupted", 259200), ("recovery", 86400)):
            config = producer.configuration(study, "acceptance")
            self.assertNotIn("resource_sample_seconds", config)
            self.assertEqual(config["seconds"], duration)
            self.assertEqual(config["agents"], 12)
            self.assertEqual(config["periods_seconds"]["mutation"], 60)
            self.assertEqual(config["periods_seconds"]["proposal"], 300)
            self.assertEqual(config["periods_seconds"]["renewal"], 120)
            self.assertEqual(config["periods_seconds"]["revocation"], 600)
            with self.assertRaisesRegex(ValueError, "diagnostic only"):
                producer.configuration(study, "acceptance", resource_sample_seconds=60)

    def test_diagnostic_registration_rejects_invalid_intervals(self):
        for interval in (True, 0, -1, 301, 60.0):
            with self.assertRaisesRegex(ValueError, "interval"):
                producer.configuration("uninterrupted", "diagnostic", 60, resource_sample_seconds=interval)
        default = producer.configuration("uninterrupted", "diagnostic", 60)
        sampled = producer.configuration("uninterrupted", "diagnostic", 60, resource_sample_seconds=60)
        self.assertEqual(sampled.pop("resource_sample_seconds"), 60)
        self.assertEqual(default, sampled)
        self.assertIn("node_sdk_resources.mjs", producer.EXTRA_HARNESSES)
        self.assertIn("mixed_memory_resources.py", producer.EXTRA_HARNESSES)

    def test_missing_counters_are_not_fabricated(self):
        value = reply(101, False)
        resources.validate_reply(value, 101)
        value["sdk"]["pending"] = 0
        with self.assertRaisesRegex(ValueError, "MissingCounters"):
            resources.validate_reply(value, 101)

    def test_malformed_identity_clock_counters_and_ownership_refuse(self):
        variants = []
        for key, value in (("pid", True), ("pid", 102), ("runtime", "arbitrary text"), ("monotonic_ms", float("nan"))):
            row = reply(101)
            row["resources"][key] = value
            variants.append(row)
        for value in (True, -1, 2**53, 1.5, None):
            row = reply(101)
            row["resources"]["memory_bytes"]["rss"] = value
            variants.append(row)
        row = reply(101)
        del row["resources"]["memory_bytes"]["external"]
        variants.append(row)
        row = reply(101)
        row["sdk"]["transport_ownership"]["sockets"] = 0
        variants.append(row)
        row = reply(101)
        row["sdk"]["pending"] = 9
        variants.append(row)
        row = reply(101)
        row["resources"]["privatePayload"] = "synthetic excluded value"
        variants.append(row)
        for row in variants:
            with self.subTest(row=row), self.assertRaises(ValueError):
                resources.validate_reply(row, 101)

    def test_active_resource_names_and_cardinality_are_bounded(self):
        for counts in ({"arbitrary secret text": 1}, {"X"+str(i): 1 for i in range(129)}, {"PipeWrap": True}):
            value = reply(101)
            value["resources"]["active_resources"] = counts
            with self.assertRaises(ValueError):
                resources.validate_reply(value, 101)

    def test_existing_six_owned_queues_share_one_original_deadline(self):
        roster = actors()
        journal = Mock()
        timeouts = []
        for actor in roster[1::2]:
            original = actor.replies.get
            actor.replies.get = lambda *, timeout, get=original: (timeouts.append(timeout), get(timeout=timeout))[1]
        clock = iter([100, *([100]*6), 100, 101, 102, 103, 104, 104.5, 104.8, 104.9])
        resources.ResourceCollector(journal, lambda: next(clock)).collect(roster, elapsed=0.1)
        self.assertEqual(timeouts, [5, 4, 3, 2, 1, 0.5])
        for i, actor in enumerate(roster):
            if i % 2:
                actor.send.assert_called_once_with({"op": "resources_diagnostic"})
                self.assertTrue(actor.replies.empty())
            else:
                actor.send.assert_not_called()
        row = journal.append.call_args.args[0]
        self.assertEqual(row["original_end_monotonic"], 105)
        self.assertIsNone(row["failure_class"])
        self.assertFalse(row["release_qualified"])

    def test_rejected_frame_is_hashed_and_all_other_requested_replies_drained(self):
        roster = actors()
        bad = roster[1].replies.get_nowait()
        bad["privatePayload"] = "synthetic excluded value"
        roster[1].replies.put(bad)
        journal = Mock()
        collector = resources.ResourceCollector(journal, lambda: 100)
        with self.assertRaisesRegex(ValueError, "Rejected"):
            collector.collect(roster, elapsed=0.1)
        row = journal.append.call_args.args[0]
        self.assertEqual(len(row["actors"]), 6)
        self.assertEqual(row["actors"][0]["invalid_reply_sha256"],
                         hashlib.sha256(json.dumps(bad, allow_nan=False, separators=(",", ":")).encode()).hexdigest())
        self.assertNotIn("synthetic excluded value", json.dumps(row))
        self.assertEqual(row["failure_class"], "ValueError")
        self.assertTrue(all(actor.replies.empty() for actor in roster[1::2]))
        self.assertEqual(collector.count, 1)

    def test_oversize_reply_preserves_only_hash_size_and_class(self):
        roster = actors()
        bad = roster[1].replies.get_nowait()
        bad["privatePayload"] = "x" * resources.MAX_SAMPLE_BYTES
        roster[1].replies.put(bad)
        journal = Mock()
        with self.assertRaisesRegex(ValueError, "Rejected"):
            resources.ResourceCollector(journal, lambda: 100).collect(roster, elapsed=0.1)
        row = journal.append.call_args.args[0]["actors"][0]
        self.assertGreater(row["invalid_reply_bytes"], resources.MAX_SAMPLE_BYTES)
        self.assertNotIn("reply", row)

    def test_expired_original_deadline_is_not_reset_for_later_actor(self):
        roster = actors()
        journal = Mock()
        clock = iter([100, *([100]*6), 101, 105, 105])
        with self.assertRaisesRegex(ValueError, "OriginalEnd"):
            resources.ResourceCollector(journal, lambda: next(clock)).collect(roster, elapsed=0.1)
        row = journal.append.call_args.args[0]
        self.assertEqual(row["original_end_monotonic"], 105)
        self.assertEqual(len(row["actors"]), 1)
        self.assertEqual(row["failure_class"], "ValueError")

    def test_queue_timeout_preserves_partial_failure_without_retry(self):
        roster = actors()
        roster[3].replies = Mock()
        roster[3].replies.get.side_effect = queue.Empty()
        journal = Mock()
        with self.assertRaises(queue.Empty):
            resources.ResourceCollector(journal, lambda: 100).collect(roster, elapsed=0.1)
        roster[3].replies.get.assert_called_once_with(timeout=5)
        row = journal.append.call_args.args[0]
        self.assertEqual(row["failure_class"], "Empty")
        self.assertEqual(len(row["actors"]), 1)

    def test_original_runtime_order_and_dead_actor_refuse_before_commands(self):
        for kind in ("order", "dead"):
            roster = actors()
            if kind == "order":
                roster[0].hello, roster[1].hello = roster[1].hello, roster[0].hello
            else:
                roster[1].process.poll = lambda: 1
            journal = Mock()
            with self.assertRaises(ValueError):
                resources.ResourceCollector(journal, lambda: 100).collect(roster, elapsed=0.1)
            self.assertTrue(all(actor.send.call_count == 0 for actor in roster))
            self.assertEqual(journal.append.call_args.args[0]["failure_class"], "ValueError")

    def replay_rows(self, rows, *, raw_mutation=None, config_mutation=None):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "resources.jsonl"
            journal = Journal(path, 1024**2)
            try:
                for row in rows:
                    journal.append(row)
            finally:
                journal.close()
            if raw_mutation:
                path.write_bytes(raw_mutation(path.read_bytes()))
            config = producer.configuration("uninterrupted", "diagnostic", 60, resource_sample_seconds=30)
            if config_mutation:
                config_mutation(config)
            return resources.replay(path, config, list(range(100, 112))), path.read_bytes()

    def test_actual_exclusive_journal_digest_and_independent_replay(self):
        result, raw = self.replay_rows([observation(0, 0.1), observation(1, 30.2), observation(2, 59.9)])
        self.assertEqual(result["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["samples"], 3)
        self.assertEqual(result["sdk_counters_unavailable_agents"], [1])
        self.assertEqual(result["transport_ownership"], "unobserved")
        self.assertFalse(result["release_qualified"])

    def test_independent_replay_rejects_forged_identity_and_scope(self):
        mutations = [lambda r: r.update(sample=True), lambda r: r.update(release_qualified=True),
                     lambda r: r.update(privatePayload="synthetic excluded value"),
                     lambda r: r.update(finished_monotonic=1006),
                     lambda r: r["actors"][0].update(agent=True),
                     lambda r: r["actors"][0].update(pid=103),
                     lambda r: r["actors"].reverse()]
        for mutate in mutations:
            rows = [observation(0, 0.1), observation(1, 59.9)]
            mutate(rows[0])
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                self.replay_rows(rows)

    def test_independent_replay_rejects_missing_duplicate_truncated_and_oversize_evidence(self):
        for mutation in (lambda raw: raw.replace(b'"sequence":0', b'"sequence":false', 1),
                         lambda raw: raw.replace(b'"sample":0', b'"sample":0,"sample":0', 1),
                         lambda raw: raw[:-1],
                         lambda raw: b"x" * (6*resources.MAX_SAMPLE_BYTES+4097)):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.replay_rows([observation(0, 0.1), observation(1, 59.9)], raw_mutation=mutation)
        with self.assertRaisesRegex(ValueError, "Missing"):
            self.replay_rows([])
        with self.assertRaisesRegex(ValueError, "JournalBound"):
            self.replay_rows([observation(0, 0.1)], config_mutation=lambda c: c.update(max_observation_bytes=1))

    def test_independent_replay_rejects_missing_first_last_gap_and_far_future_sample(self):
        for rows in ([observation(0, 6)], [observation(0, 0.1), observation(1, 66)],
                     [observation(0, 0.1), observation(1, 0)], [observation(0, 0.1), observation(1, 1000)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.replay_rows(rows)
        with self.assertRaisesRegex(ValueError, "FinalMissing"):
            self.replay_rows([observation(0, 0.1)], config_mutation=lambda c: c.update(seconds=100))
        with self.assertRaisesRegex(ValueError, "DiagnosticOnly"):
            self.replay_rows([observation(0, 0.1)], config_mutation=lambda c: c.update(purpose="acceptance"))

    def test_sampling_follows_real_cycle_dispatch_and_never_catches_up_with_bursts(self):
        soak = resources.ResourceDiagnosticSoak.__new__(resources.ResourceDiagnosticSoak)
        soak.started = 100
        soak.config = {"resource_sample_seconds": 60}
        soak.actors = actors()
        soak.resources = Mock()
        soak.next_resource_sample = 0
        order = []
        soak.resources.collect.side_effect = lambda *a, **k: order.append("resources")
        with patch.object(Soak, "cycle", side_effect=lambda: order.append("cycle")), \
                patch.object(resources.time, "monotonic", side_effect=[101, 120, 300, 301]):
            for _ in range(4):
                soak.cycle()
        self.assertEqual(order, ["cycle", "resources", "cycle", "cycle", "resources", "cycle"])
        self.assertEqual(soak.resources.collect.call_count, 2)
        self.assertEqual(soak.next_resource_sample, 260)


if __name__ == "__main__":
    unittest.main()
