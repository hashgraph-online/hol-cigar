import json
import unittest
import weakref
from pathlib import Path

from cigar_sdk import host_startup_lifecycle as m

GOLD = json.loads((Path(__file__).parents[2] / "fixtures/host-startup-lifecycle-v1.json").read_text())


def copy(v):
    return json.loads(json.dumps(v))


def observation(v, attributes):
    return {"value": v, "attributes": attributes}


class Meter:
    def __init__(self) -> None:
        self.gauges = {}

    def create_observable_gauge(self, name, *, unit, callbacks):
        self.gauges[name] = (unit, callbacks[0])
        return object()

    def read(self, name):
        return self.gauges["cigar.host.startup." + name][1]()

    def collect(self, raw):
        for name, (_unit, callback) in self.gauges.items():
            for row in callback():
                raw[name] = row["value"]
        return m.project_startup_values(raw)


class StartupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = copy(GOLD[0]["capabilities"])
        self.o = m.StartupLifecycleObserver("0.15.0")

    def test_cross_language_golden(self) -> None:
        for row in GOLD:
            o = m.StartupLifecycleObserver("0.15.0")
            o.offer(row["capabilities"])
            self.assertEqual(o.snapshot()["measures"], row["expected"])

    def test_repeated_cached_poll_not_transition(self) -> None:
        for _ in range(3):
            self.o.offer(self.h)
        self.assertEqual(self.o.snapshot()["measures"]["observed_epoch_transitions"], 0)

    def test_adjacent_transition(self) -> None:
        self.o.offer(self.h)
        self.h["epoch"] = "b" * 64
        self.o.offer(self.h)
        self.assertEqual(self.o.snapshot()["measures"]["observed_epoch_transitions"], 1)

    def test_gap_breaks_adjacency(self) -> None:
        self.o.offer(self.h)
        self.o.offer()
        self.h["epoch"] = "b" * 64
        self.o.offer(self.h)
        self.assertEqual(self.o.diagnostics()["observed_epoch_transitions"], 0)

    def test_invalid_breaks_adjacency(self) -> None:
        self.o.offer(self.h)
        self.o.offer({"secret": "private"})
        self.h["epoch"] = "b" * 64
        self.o.offer(self.h)
        self.assertEqual(self.o.diagnostics()["observed_epoch_transitions"], 0)

    def test_expiry_breaks_adjacency(self) -> None:
        now = [0]
        o = m.StartupLifecycleObserver("0.15.0", ttl_seconds=1, clock=lambda: now[0])
        o.offer(self.h)
        now[0] = 1
        self.h["epoch"] = "b" * 64
        o.offer(self.h)
        self.assertEqual(o.diagnostics()["observed_epoch_transitions"], 0)

    def test_close_permanent(self) -> None:
        self.o.offer(self.h)
        self.o.close()
        self.o.offer(self.h)
        self.assertEqual(self.o.snapshot()["state"], "closed")
        self.assertFalse(self.o.snapshot()["available"])

    def test_missing_storage_unknown_not_memory(self) -> None:
        del self.h["storage"]
        self.o.offer(self.h)
        self.assertEqual(self.o.snapshot()["measures"], {})
        self.assertEqual(self.o.diagnostics()["state"], "invalid")

    def test_version_mismatch_is_not_live_readiness(self) -> None:
        self.h["core_version"] = "0.14.0"
        self.o.offer(self.h)
        s = self.o.snapshot()
        self.assertEqual(s["measures"]["core_version_match"], 0)
        self.assertNotIn("readiness", s["measures"])

    def test_restored_false_not_missing(self) -> None:
        self.h["storage"]["restored"] = False
        self.o.offer(self.h)
        self.assertEqual(self.o.snapshot()["measures"]["startup_restored"], 0)
        self.o.offer()
        self.assertNotIn("startup_restored", self.o.snapshot()["measures"])

    def test_schema_numeric_types(self) -> None:
        for key, value in [("port", True), ("port", 65536), ("max_frame_bytes", 1), ("requires_hol_services", 0)]:
            h = copy(self.h)
            h[key] = value
            self.o.offer(h)
            self.assertEqual(self.o.diagnostics()["state"], "invalid")

    def test_hostile_key_not_compared(self) -> None:
        seen = []

        class Key:
            def __hash__(self):
                return hash("epoch")

            def __eq__(self, other):
                seen.append(other)
                raise AssertionError("probed")

        h = {Key(): "a" * 64}
        h.update({k: v for k, v in self.h.items() if k != "epoch"})
        self.o.offer(h)
        self.assertEqual(seen, [])
        self.assertEqual(self.o.diagnostics()["state"], "invalid")

    def test_feature_type_and_bound(self) -> None:
        for value in [
            tuple(self.h["capabilities"]),
            [True],
            ["x"] * 65,
            ["x" * 129],
            ["mutual_grant_proof.v1", object()],
        ]:
            h = dict(self.h, capabilities=value)
            self.o.offer(h)
            self.assertEqual(self.o.diagnostics()["state"], "invalid")

    def test_private_epoch_serialization(self) -> None:
        self.o.offer(self.h)
        self.assertNotIn("a" * 64, repr(self.o))
        self.assertNotIn("a" * 64, json.dumps([self.o.snapshot(), self.o.diagnostics()]))
        with self.assertRaises(TypeError):
            vars(self.o)

    def test_transition_saturation(self) -> None:
        self.o.offer(self.h)
        self.o._StartupLifecycleObserver__transitions = m.MAX
        self.h["epoch"] = "b" * 64
        self.o.offer(self.h)
        self.assertEqual(self.o.diagnostics()["observed_epoch_transitions"], m.MAX)

    def test_cumulative_gated_close_expiry_missing(self) -> None:
        now = [0]
        meter = Meter()
        o = m.StartupLifecycleObserver("0.15.0", ttl_seconds=1, clock=lambda: now[0])
        o.bind_meter(meter, observation)
        raw = {}
        o.offer(self.h)
        self.assertEqual(len(meter.collect(raw)["measures"]), 10)
        o.offer()
        self.assertFalse(meter.collect(raw)["available"])
        o.offer(self.h)
        meter.collect(raw)
        now[0] = 1
        self.assertFalse(meter.collect(raw)["available"])
        o.offer(self.h)
        meter.collect(raw)
        o.close()
        self.assertFalse(meter.collect(raw)["available"])
        self.assertEqual(raw["cigar.host.startup.startup_restored"], 1)

    def test_weak_owner_tombstones(self) -> None:
        meter = Meter()
        o = m.StartupLifecycleObserver("0.15.0")
        o.bind_meter(meter, observation)
        o.offer(self.h)
        reference = weakref.ref(o)
        del o
        self.assertIsNone(reference())
        self.assertEqual(meter.read("available.closed")[0]["value"], 1)
        self.assertEqual(meter.read("available.snapshot")[0]["value"], 0)

    def test_reentry_and_callback_failure(self) -> None:
        meter = Meter()
        seen = []

        def factory(v, attributes):
            seen.append(meter.read("cached_handshake"))
            return observation(v, attributes)

        self.o.bind_meter(meter, factory)
        self.o.offer(self.h)
        meter.read("cached_handshake")
        self.assertEqual(seen, [()])
        o = m.StartupLifecycleObserver("0.15.0")
        meter = Meter()

        def fail(*a, **k):
            raise RuntimeError("private")

        o.bind_meter(meter, fail)
        o.offer(self.h)
        self.assertEqual(meter.read("cached_handshake"), ())
        self.assertEqual(o.diagnostics()["state"], "closed")
        self.assertNotIn("private", json.dumps(o.diagnostics()))

    def test_reader_missing_or_conflicting_flags(self) -> None:
        key = "cigar.host.startup.cached_handshake"
        self.assertFalse(m.project_startup_values({key: 1})["available"])
        self.assertFalse(
            m.project_startup_values(
                {key: 1, "cigar.host.startup.available.snapshot": 1, "cigar.host.startup.available.closed": 1}
            )["available"]
        )

    def test_owned_validation_fields(self) -> None:
        source = {"mode": "memory", "restored": False}
        owned = m.fields(source, ("mode", "restored"))
        source["mode"] = "private"
        self.assertEqual(owned["mode"], "memory")
        self.assertIsNot(owned, source)

    def test_partial_binding_failure_and_close_before_bind(self) -> None:
        class Bad(Meter):
            def create_observable_gauge(self, name, *, unit, callbacks):
                if len(self.gauges) == 2:
                    raise RuntimeError("private")
                return super().create_observable_gauge(name, unit=unit, callbacks=callbacks)

        meter = Bad()
        self.o.offer(self.h)
        with self.assertRaisesRegex(m.StartupLifecycleError, "^HostStartupObserverUnavailable$"):
            self.o.bind_meter(meter, observation)
        self.assertFalse(self.o.snapshot()["available"])
        self.assertEqual(self.o.diagnostics()["state"], "closed")
        with self.assertRaises(m.StartupLifecycleError):
            self.o.bind_meter(meter, observation)
        for _name, (_unit, callback) in meter.gauges.items():
            self.assertEqual(callback(), ())
        o = m.StartupLifecycleObserver("0.15.0")
        o.close()
        meter = Meter()
        with self.assertRaises(m.StartupLifecycleError):
            o.bind_meter(meter, observation)
        self.assertEqual(meter.gauges, {})

    def test_missing_secondary_validity_flag(self) -> None:
        raw = {
            "cigar.host.startup.cached_handshake": 1,
            **{"cigar.host.startup.available." + x: int(x == "snapshot") for x in m.FLAGS},
        }
        del raw["cigar.host.startup.available.expired"]
        self.assertFalse(m.project_startup_values(raw)["available"])

    def test_fixed_empty_attributes_and_one_binding(self) -> None:
        meter = Meter()
        self.o.bind_meter(meter, observation)
        self.o.offer(self.h)
        self.assertEqual(len(meter.gauges), 15)
        for _name, (unit, callback) in meter.gauges.items():
            self.assertIn(unit, ["1", "{transition}"])
            for row in callback():
                self.assertEqual(row["attributes"], {})
        with self.assertRaises(m.StartupLifecycleError):
            self.o.bind_meter(meter, observation)


if __name__ == "__main__":
    unittest.main()
