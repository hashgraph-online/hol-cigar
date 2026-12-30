"""Admission-clock races and missed-slot accounting without real waits."""

import unittest
from node_schedule import RpcSlots, next_sample_delay


class ScheduleTests(unittest.TestCase):
    def test_one_claim_per_slot_and_boundary_refusal(self):
        schedule = RpcSlots(1, 3)
        self.assertTrue(schedule.claim(0.1))
        self.assertFalse(schedule.claim(0.999))
        self.assertTrue(schedule.claim(1))
        self.assertTrue(schedule.claim(2.999))
        self.assertFalse(schedule.claim(3))
        self.assertFalse(schedule.claim(4))
        self.assertEqual(
            schedule.snapshot(),
            {"period_seconds": 1, "last_slot": 2, "admitted": 3, "missed": 0},
        )

    def test_late_clock_skips_without_catchup(self):
        schedule = RpcSlots(1, 10)
        self.assertTrue(schedule.claim(2.4))
        self.assertFalse(schedule.claim(2.5))
        self.assertTrue(schedule.claim(6.1))
        self.assertEqual(schedule.snapshot()["missed"], 5)
        snapshot = schedule.snapshot()
        snapshot["admitted"] = 999
        self.assertEqual(schedule.snapshot()["admitted"], 2)

    def test_regression_nonfinite_and_registration_refused(self):
        for value in (-1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                RpcSlots(value, 10)
            with self.assertRaises(ValueError):
                RpcSlots(1, value)
            with self.assertRaises(ValueError):
                RpcSlots(1, 10).claim(value)
        schedule = RpcSlots(1, 10)
        schedule.claim(2)
        with self.assertRaises(ValueError):
            schedule.claim(1.9)

    def test_sampling_targets_next_future_slot_not_catchup(self):
        self.assertAlmostEqual(next_sample_delay(2.9, 1), 0.1)
        self.assertEqual(next_sample_delay(3, 1), 1)
        self.assertAlmostEqual(next_sample_delay(0.06, 0.025), 0.015)
        for value in (-1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                next_sample_delay(value, 1)


if __name__ == "__main__":
    unittest.main()
