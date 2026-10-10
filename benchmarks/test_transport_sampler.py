"""Closed public snapshot validation; no native or endurance qualification."""
import copy
import unittest
from typing import Any

import broker_endurance as producer
from mixed_memory_resources import TRANSPORT_KINDS, TRANSPORT_PROFILE, validate_reply, validate_transport


def sample() -> dict[str, Any]:
    return {"schema": "cigar.client-transport-ownership.v1", "enabled": True,
        "scope": "individual_client_registered_resources", "coverage_complete": True,
        "saturated": False, "omitted_socket_observations": 0,
        **{key: dict.fromkeys(TRANSPORT_KINDS, 0) for key in
           ("active", "peak", "tracked_active", "tracked_peak")}}


class TransportSnapshotControls(unittest.TestCase):
    def test_explicit_profile_requires_diagnostic_cadence_and_preserves_default(self) -> None:
        for study in ("uninterrupted", "recovery"):
            base = producer.configuration(study, "diagnostic", 60, resource_sample_seconds=60)
            selected = producer.configuration(study, "diagnostic", 60, resource_sample_seconds=60,
                                               resource_diagnostic_profile=TRANSPORT_PROFILE)
            self.assertEqual(selected.pop("resource_diagnostic_profile"), TRANSPORT_PROFILE)
            self.assertEqual(base, selected)
            for options in ({"resource_diagnostic_profile": "foreign", "resource_sample_seconds": 60},
                            {"resource_diagnostic_profile": TRANSPORT_PROFILE}):
                with self.assertRaises(ValueError):
                    producer.configuration(study, "diagnostic", 60, **options)
            with self.assertRaises(ValueError):
                producer.configuration(study, "acceptance", resource_sample_seconds=60,
                                       resource_diagnostic_profile=TRANSPORT_PROFILE)

    def test_v2_reply_requires_explicit_profile_and_observed_lifecycle(self) -> None:
        from test_mixed_memory_resources import reply
        value = reply(101)
        value["sdk"].update(schema="cigar.sdk-resource-diagnostic.v2", transport_ownership=sample())
        validate_reply(value, 101, profile=TRANSPORT_PROFILE)
        with self.assertRaisesRegex(ValueError, "ResourceSampleSdkSchema"):
            validate_reply(value, 101)
        value["sdk"]["status"] = "unavailable"
        with self.assertRaisesRegex(ValueError, "ResourceSampleSdkTransportRequired"):
            validate_reply(value, 101, profile=TRANSPORT_PROFILE)

    def test_complete_and_incomplete_public_counts(self) -> None:
        value = sample()
        validate_transport(value)
        value.update(coverage_complete=False, omitted_socket_observations=1, active=None, peak=None)
        validate_transport(value)

    def test_incomplete_exact_zero_is_never_accepted(self) -> None:
        value = sample()
        value.update(coverage_complete=False, omitted_socket_observations=1)
        with self.assertRaisesRegex(ValueError, "ResourceSampleTransportCoverage"):
            validate_transport(value)

    def test_unknown_fields_boolean_counts_and_disabled_refuse(self) -> None:
        value = sample()
        variants = [copy.deepcopy(value) for _ in range(4)]
        variants[0]["private"] = "never retained"
        variants[1]["tracked_active"]["sockets"] = True
        variants[2]["enabled"] = False
        variants[3]["tracked_active"]["extra"] = 0
        for v in variants:
            with self.subTest(value=v), self.assertRaises(ValueError):
                validate_transport(v)

    def test_peak_and_complete_coverage_consistency(self) -> None:
        value = sample()
        value["tracked_active"]["sockets"] = 1
        with self.assertRaisesRegex(ValueError, "ResourceSampleTransportPeak"):
            validate_transport(value)
        value = sample()
        value["omitted_socket_observations"] = 1
        with self.assertRaisesRegex(ValueError, "ResourceSampleTransportCoverage"):
            validate_transport(value)


if __name__ == "__main__":
    unittest.main()
