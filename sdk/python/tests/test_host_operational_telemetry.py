import json
import threading
import unittest
import weakref
from pathlib import Path

from cigar_sdk import host_operational_telemetry as m

GOLD = json.loads((Path(__file__).parents[2] / "fixtures/host-operational-telemetry-v1.json").read_text())


class Meter:
    def __init__(self) -> None:
        self.gauges = {}

    def create_observable_gauge(self, name, *, unit, callbacks):
        self.gauges[name] = (unit, callbacks[0])
        return object()

    def read(self, name):
        return self.gauges["cigar.host." + name][1]()


def obs(value, attributes):
    return {"value": value, "attributes": attributes}


class HostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.p = json.loads(json.dumps(GOLD[0]["pressure"]))
        self.s = json.loads(json.dumps(GOLD[0]["storage"]))

    def test_golden(self) -> None:
        for case in GOLD:
            self.assertEqual(m.project_host_diagnostics(case["pressure"], case["storage"]), case["expected"])

    def test_integer_and_overflow(self) -> None:
        for v in [True, -1, 1.1, float("inf"), m.MAX + 1, "1"]:
            self.p["retained"]["tickets"] = v
            with self.assertRaises(m.HostTelemetryError):
                m.project_host_diagnostics(self.p)

    def test_independent_counter_peaks(self) -> None:
        self.p["transport"]["connections"].update(used=9, peak=2, limit=10)
        m.project_host_diagnostics(self.p)
        for key in ["used", "peak"]:
            self.p["transport"]["connections"][key] = 11
            with self.assertRaises(m.HostTelemetryError):
                m.project_host_diagnostics(self.p)
            self.p["transport"]["connections"][key] = 1

    def test_closed_schema_redaction(self) -> None:
        self.p["retained"]["sourceURL"] = "secret"
        with self.assertRaisesRegex(m.HostTelemetryError, "^InvalidHostOperationalReply$"):
            m.project_host_diagnostics(self.p)

    def test_no_hostile_mapping(self) -> None:
        class Bad(dict):
            def __len__(self):
                raise AssertionError("probed")

        with self.assertRaises(m.HostTelemetryError):
            m.project_host_diagnostics(Bad())

    def test_hostile_row_key_not_compared(self) -> None:
        hits = []

        class Key:
            def __hash__(self):
                return hash("unattributed_us")

            def __eq__(self, other):
                hits.append(other)
                raise AssertionError("probed")

        storage = dict(
            schema="cigar.storage-diagnostics.v1",
            mode="sqlite-rows.v1",
            mutation_and_index_us=1,
            last_commit={Key(): 1},
        )
        with self.assertRaises(m.HostTelemetryError):
            m.project_host_diagnostics(None, storage)
        self.assertEqual(hits, [])

    def test_oversized_row_refused_before_key_scan(self) -> None:
        hits = []

        class Key:
            def __hash__(self):
                return hash("unattributed_us")

            def __eq__(self, other):
                hits.append(other)
                raise AssertionError("probed")

        data = {Key(): 1, **{str(k): 1 for k in range(9)}}
        storage = dict(
            schema="cigar.storage-diagnostics.v1", mode="sqlite-rows.v1", mutation_and_index_us=1, last_commit=data
        )
        with self.assertRaises(m.HostTelemetryError):
            m.project_host_diagnostics(None, storage)
        self.assertEqual(hits, [])

    def test_threaded_overlapping_callback(self) -> None:
        meter = Meter()
        entered = threading.Event()
        release = threading.Event()
        results = []

        def factory(value, attributes):
            entered.set()
            if not release.wait(2):
                raise AssertionError("fixture stalled")
            return obs(value, attributes)

        bridge = m.HostOperationalTelemetry(meter, factory)
        bridge.offer(self.p)
        worker = threading.Thread(target=lambda: results.append(meter.read("pressure.retained.tickets")))
        worker.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assertEqual(meter.read("pressure.retained.tickets"), ())
            bridge.close()  # state lock is not held while caller factory blocks
        finally:
            release.set()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results, [()])

    def test_memory_nonnull_refused(self) -> None:
        self.s["mode"] = "memory"
        with self.assertRaises(m.HostTelemetryError):
            m.project_host_diagnostics(None, self.s)

    def test_missing_not_zero(self) -> None:
        value = m.project_host_diagnostics()
        self.assertEqual(value["measures"], [])
        self.assertEqual(value["available"], dict(pressure=False, storage=False, commit=False))

    def test_modes_replace_stale(self) -> None:
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs)
        bridge.offer(self.p, self.s)
        self.assertTrue(meter.read("storage.last_commit.checkpoint_bytes"))
        bridge.offer(
            None,
            dict(
                schema="cigar.storage-diagnostics.v1", mode="sqlite-rows.v1", mutation_and_index_us=1, last_commit=None
            ),
        )
        self.assertEqual(meter.read("storage.last_commit.checkpoint_bytes"), ())
        self.assertEqual(meter.read("available.commit")[0]["value"], 0)

    def test_expiry_and_drop(self) -> None:
        now = [0]
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs, ttl_seconds=1, clock=lambda: now[0])
        bridge.offer(self.p)
        now[0] = 1
        self.assertEqual(meter.read("pressure.retained.tickets"), ())
        self.assertEqual(bridge.diagnostics()["dropped"], 1)

    def test_invalid_clears(self) -> None:
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs)
        bridge.offer(self.p)
        bridge.offer({"private": "data"})
        self.assertEqual(meter.read("pressure.retained.tickets"), ())
        self.assertEqual(bridge.diagnostics()["invalid"], 1)

    def test_callback_failure_circuit(self) -> None:
        meter = Meter()

        def fail(*a, **k):
            raise RuntimeError("private")

        bridge = m.HostOperationalTelemetry(meter, fail)
        bridge.offer(self.p)
        self.assertEqual(meter.read("pressure.retained.tickets"), ())
        bridge.offer(self.p)
        self.assertEqual(meter.read("pressure.retained.tickets"), ())
        self.assertEqual(bridge.diagnostics()["callback_failures"], 1)

    def test_reentrant_callback(self) -> None:
        meter = Meter()
        seen = []

        def factory(v, attributes):
            seen.append(meter.read("pressure.retained.tickets"))
            return obs(v, attributes)

        bridge = m.HostOperationalTelemetry(meter, factory)
        bridge.offer(self.p)
        meter.read("pressure.retained.tickets")
        self.assertEqual(seen, [()])

    def test_close_and_weak_provider(self) -> None:
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs)
        bridge.offer(self.p)
        bridge.close()
        self.assertEqual(meter.read("pressure.retained.tickets"), ())
        reference = weakref.ref(bridge)
        del bridge
        self.assertIsNone(reference())
        self.assertEqual(meter.read("pressure.retained.tickets"), ())

    def test_fixed_names_units_no_labels(self) -> None:
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs)
        bridge.offer(self.p, self.s)
        self.assertLessEqual(len(meter.gauges), 53)
        for _name, (unit, callback) in meter.gauges.items():
            for observation in callback():
                self.assertEqual(observation["attributes"], {})
            self.assertIn(unit, ["By", "us", "{item}", "{event}", "{connection}", "1"])

    def test_cumulative_reader_missing_expiry_close(self) -> None:
        now = [0]
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs, ttl_seconds=1, clock=lambda: now[0])
        raw = {}

        def collect():
            for name, (_u, callback) in meter.gauges.items():
                for row in callback():
                    raw[name] = row["value"]
            return m.project_collected_values(raw)

        bridge.offer(self.p, self.s)
        self.assertEqual(len(collect()["measures"]), 43)
        bridge.offer(None, None)
        self.assertEqual(collect()["measures"], [])
        self.assertIn("cigar.host.pressure.retained.tickets", raw)
        bridge.offer(self.p, self.s)
        collect()
        now[0] = 1
        self.assertEqual(collect()["measures"], [])
        bridge.offer(self.p, self.s)
        collect()
        bridge.close()
        self.assertEqual(collect()["measures"], [])

    def test_reader_mode_optional_presence(self) -> None:
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs)
        raw = {}

        def collect():
            for name, (_u, callback) in meter.gauges.items():
                for row in callback():
                    raw[name] = row["value"]
            return m.project_collected_values(raw)

        bridge.offer(None, self.s)
        collect()
        rows = dict(GOLD[1]["storage"])
        rows["last_commit"] = dict(rows["last_commit"], unattributed_us=99)
        bridge.offer(None, rows)
        first = collect()
        self.assertTrue(any(x["name"].endswith("unattributed_us") for x in first["measures"]))
        bridge.offer(None, GOLD[1]["storage"])
        next_value = collect()
        self.assertFalse(
            any(
                x["name"].endswith("checkpoint_bytes") or x["name"].endswith("unattributed_us")
                for x in next_value["measures"]
            )
        )
        rows["last_commit"] = None
        bridge.offer(None, rows)
        self.assertFalse(collect()["available"]["commit"])

    def test_reader_missing_and_zero_flags_fail_closed(self) -> None:
        key = "cigar.host.pressure.retained.tickets"
        for raw in [{key: 9}, {key: 9, "cigar.host.available.pressure": 0}]:
            self.assertEqual(m.project_collected_values(raw)["measures"], [])
        with self.assertRaises(m.HostTelemetryError):
            m.project_collected_values({key: 9, "private": 1})

    def test_tombstones_after_weak_owner_loss(self) -> None:
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs)
        bridge.offer(self.p)
        reference = weakref.ref(bridge)
        del bridge
        self.assertIsNone(reference())
        self.assertEqual(meter.read("available.pressure")[0]["value"], 0)

    def test_poll_not_commit_event(self) -> None:
        meter = Meter()
        bridge = m.HostOperationalTelemetry(meter, obs)
        bridge.offer(None, self.s)
        self.assertEqual(
            meter.read("storage.last_commit.durable_commit_us"), meter.read("storage.last_commit.durable_commit_us")
        )
        self.assertEqual(bridge.diagnostics()["offered"], 1)


if __name__ == "__main__":
    unittest.main()
