"""Check the proposed v7 limits without writing to a device."""

from copy import deepcopy
import unittest

import durable_capacity as capacity
from durable_acceptance_checkpoint_contract import (
    COMBINED_EXECUTION_SCHEMA,
    storage_options,
)
from durable_acceptance_controller import verify_growth


def backing(device, free=3 * 1024**4):
    return {"device": device, "free_bytes": free, "capacity_bytes": 3 * 1024**4}


class CapacityTests(unittest.TestCase):
    def test_original_matrix_and_all_copies_are_budgeted_twice(self):
        report = capacity.estimate(backing(1), backing(2))
        self.assertEqual((report["cases"], report["database_copies"]), (256, 11520))
        db = 24 * 1024**2 + 65536
        auxiliary = 43 * (16 * 1024**2 + 144 * 1024) + 36 * 1024**2
        self.assertEqual(
            report["artifacts"]["required_free_bytes"],
            220 * 1024**3 + 512 * (45 * db + auxiliary),
        )
        ceiling = (100000 - 64) * 4 * 1024**2
        self.assertEqual(
            report["stores"]["required_free_bytes"],
            220 * 1024**3 + 512 * 5 * db + ceiling,
        )
        self.assertEqual(report["pressure_allowance_bytes"], ceiling)
        self.assertTrue(report["space_including_pressure_sufficient"])
        self.assertFalse(report["execution_authorized"] or report["release_qualified"])

    def test_separate_floors_and_pressure_are_individually_enforced(self):
        r = capacity.estimate(backing(1), backing(2), 4096)
        a, b = (r[k]["required_free_bytes"] for k in ("artifacts", "stores"))
        for left, right, ok in [
            (a, b, True),
            (a - 1, b + 100, False),
            (a + 100, b - 1, False),
        ]:
            result = capacity.estimate(backing(1, left), backing(2, right), 4096)
            self.assertIs(result["space_including_pressure_sufficient"], ok)
        with self.assertRaises(ValueError):
            capacity.estimate(backing(1), backing(1))
        for invalid in (True, 0, -1, capacity.PRESSURE_CEILING + 1):
            with self.assertRaises(ValueError):
                capacity.estimate(backing(1), backing(2), invalid)

    def test_execution_consumes_exact_limits_with_matching_compactor(self):
        fields = capacity.storage_fields()
        registration = {**fields, "schema": COMBINED_EXECUTION_SCHEMA}
        self.assertEqual(
            storage_options(registration),
            {
                "max_checkpoint_bytes": 12 * 1024**2,
                "max_database_bytes": 24 * 1024**2 + 65536,
            },
        )
        bad = deepcopy(registration)
        bad["compactor"]["max_checkpoint_bytes"] -= 1
        with self.assertRaises(ValueError):
            storage_options(bad)
        for role, field in (
            ("artifact_volume", "retained_growth_bytes"),
            ("pressure", "remaining_growth_bytes"),
        ):
            bad = deepcopy(fields)
            spec = (
                bad[role] if role == "artifact_volume" else bad[role]["specification"]
            )
            spec[field] -= 1
            with self.assertRaises(ValueError):
                verify_growth(bad, bad["schedule_profile"])
