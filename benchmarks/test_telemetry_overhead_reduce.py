"""Synthetic numerical contracts, never actual provider/overhead admission."""

import copy
import json
import tempfile
import unittest
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from unittest.mock import patch

import telemetry_overhead_reduce as r


def fixture():
    registration = {
        "seed": 17,
        "order": r.treatment_order(17),
        "slots": list(r.SLOTS),
        "fixture_sha256": r.FIXTURE_SHA256,
        "expected_rendered_sha256": ["a" * 64] * 12,
    }
    cells = []
    for block, order in enumerate(registration["order"]):
        for mode in order:
            actors = []
            for slot, runtime in enumerate(r.SLOTS):
                timing = {"queue_us": 1, "service_us": 2} if runtime == "python" else None
                samples = [
                    {
                        "sequence": i,
                        "lane": 0,
                        "compile": {"status": "ok", "elapsed_ms": 100, "timing": timing},
                        "forget": {"status": "ok", "elapsed_ms": 10, "timing": timing},
                        "rendered_sha256": "a" * 64,
                    }
                    for i in range(16)
                ]
                actors.append(
                    {
                        "slot": slot,
                        "runtime": runtime,
                        "status": "ok",
                        "kind": "measure",
                        "samples": samples,
                        "actual_start_ms": 1000,
                        "finish_ms": 4000,
                        "monotonic_window_ms": 3000,
                        "capped": False,
                        "duration_ms": 3000,
                        "native_timing": "validated-reply" if runtime == "python" else "unavailable",
                        "attempted": len(samples),
                    }
                )
            cells.append({"block": block, "mode": mode, "start_at_ms": 1000, "actors": actors})
    return {"schema": r.SCHEMA, "registration": registration, "cells": cells}


class ReducerTests(unittest.TestCase):
    def setUp(self):
        self.study = fixture()

    def test_full_primary_10000_draws_never_qualifies_release(self):
        result = r.reduce_study(self.study)
        self.assertTrue(result["numerical_criteria_satisfied"])
        self.assertEqual(len(result["cells"]), 24)
        self.assertEqual(len(result["comparisons"]), 48)
        self.assertEqual(result["bootstrap"]["draws"], 10000)
        for key in ("provider_qualified", "lifecycle_qualified", "overhead_qualified", "release_qualified"):
            self.assertIs(result[key], False)
        self.assertEqual(result["cells"][0]["actors"][0]["completed"], 16)
        self.assertEqual(result["cells"][0]["actors"][0]["operations"]["compile"]["p99_ms"], 100)

    def test_exact_five_percent_boundary_and_negative_overhead(self):
        draws = [(0, 1, 2, 3, 4, 5, 6, 7)]
        for base, enabled, passes in [
            (100, 105, False),
            (Decimal("0.1"), Decimal("0.105"), False),
            (100, Decimal("104.999999999"), True),
            (100, 99, True),
            (100, 0, True),
        ]:
            result = r.paired_estimate([Fraction(base)] * 8, [Fraction(enabled)] * 8, draws)
            self.assertIs(result["strictly_below_five_percent"], passes)
        with self.assertRaises(r.InvalidInput):
            r.paired_estimate([Fraction(0)] * 8, [Fraction(1)] * 8, draws)

    def test_joint_resampling_is_deterministic_paired_and_ordered(self):
        draws = r.block_draws(17)
        self.assertEqual(len(draws), 10000)
        self.assertEqual(draws, r.block_draws(17))
        self.assertNotEqual(draws, r.block_draws(18))
        disabled = list(map(Fraction, range(1, 9)))
        enabled = [n * 2 for n in disabled]
        result = r.paired_estimate(disabled, enabled, draws)
        self.assertEqual(result["paired_block_percentile_95"], [1, 1])
        self.assertEqual(result["overhead"], 1)
        self.assertNotEqual(r.treatment_order(17), r.treatment_order(18))

    def test_slow_single_actor_forget_outage_cannot_be_pooled(self):
        for cell in self.study["cells"]:
            if cell["mode"] == "outage":
                for sample in cell["actors"][11]["samples"]:
                    sample["forget"]["elapsed_ms"] = 11
        result = r.reduce_study(self.study)
        failed = [x for x in result["comparisons"] if not x["strictly_below_five_percent"]]
        self.assertEqual([(x["mode"], x["slot"], x["operation"]) for x in failed], [("outage", 11, "forget")])
        self.assertFalse(result["numerical_criteria_satisfied"])

    def test_unexpected_compile_and_forget_errors_retained_as_failure(self):
        for index, op in enumerate(("compile", "forget")):
            sample = self.study["cells"][0]["actors"][index]["samples"][0]
            sample[op] = {
                "status": "error",
                "code": "fixture-refusal",
                "dispatched": False,
                "elapsed_ms": 5,
                "timing": None,
            }
            if op == "compile":
                sample["forget"] = None
                sample["rendered_sha256"] = None
        result = r.reduce_study(self.study)
        self.assertFalse(result["numerical_criteria_satisfied"])
        for slot, op in enumerate(("compile", "forget")):
            row = result["cells"][0]["actors"][slot]
            self.assertEqual(row["completed"], 15)
            self.assertEqual(row["failure_representatives"], [{"sequence": 0, "operation": op, "status": "error"}])

    def test_all_failed_calls_are_not_dropped_or_empty_pass(self):
        for sample in self.study["cells"][0]["actors"][0]["samples"]:
            sample["compile"] = {"status": "harness_error", "kind": "FixtureError", "elapsed_ms": 1, "timing": None}
            sample["forget"] = None
            sample["rendered_sha256"] = None
        result = r.reduce_study(self.study)
        self.assertFalse(result["numerical_criteria_satisfied"])
        self.assertEqual(len(result["cells"][0]["actors"][0]["failure_representatives"]), 16)
        self.assertTrue(any(not c["available"] for c in result["comparisons"]))

    def test_malformed_numbers_bool_nan_infinity_negative(self):
        for value in (
            True,
            False,
            float("nan"),
            float("inf"),
            -1,
            "1",
            None,
            Decimal("1e1000000000"),
            Decimal("1e-1000000000"),
            2**53,
        ):
            with self.subTest(type=type(value).__name__):
                with self.assertRaises(r.InvalidInput):
                    r.number(value)
        self.assertEqual(r.number(Decimal("0.105")), Fraction(21, 200))

    def test_zero_baseline_denominator_refused(self):
        for cell in self.study["cells"]:
            if cell["mode"] == "disabled":
                for sample in cell["actors"][0]["samples"]:
                    sample["forget"]["elapsed_ms"] = 0
        with self.assertRaises(r.InvalidInput):
            r.reduce_study(self.study)

    def test_duplicate_missing_reordered_blocks_modes_slots_refused(self):
        mutations = [
            lambda s: s["cells"].pop(),
            lambda s: s["cells"].__setitem__(1, copy.deepcopy(s["cells"][0])),
            lambda s: s["cells"].reverse(),
            lambda s: s["cells"][0]["actors"].pop(),
            lambda s: s["cells"][0]["actors"].__setitem__(1, copy.deepcopy(s["cells"][0]["actors"][0])),
            lambda s: s["cells"][0]["actors"].reverse(),
            lambda s: s["registration"]["order"][0].reverse(),
            lambda s: s["registration"]["slots"].reverse(),
            lambda s: s["cells"][0].__setitem__("mode", "foreign"),
            lambda s: s["cells"][0].__setitem__("block", True),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutations.index(mutate)):
                study = fixture()
                mutate(study)
                with self.assertRaises(r.InvalidInput):
                    r.reduce_study(study)

    def test_bad_samples_empty_duplicate_lane_attempted_native_timing(self):
        mutations = [
            lambda a: a.__setitem__("samples", []),
            lambda a: a["samples"][1].__setitem__("sequence", 0),
            lambda a: a["samples"][0].__setitem__("lane", 1),
            lambda a: a.__setitem__("attempted", True),
            lambda a: a.__setitem__("attempted", 17),
            lambda a: a.__setitem__("native_timing", "unavailable"),
            lambda a: a["samples"][0]["compile"].__setitem__("timing", None),
            lambda a: a["samples"][0]["forget"].__setitem__("timing", None),
            lambda a: a["samples"][0].__setitem__("rendered_sha256", "bad"),
            lambda a: a["samples"][0]["compile"].__setitem__("private_ticket", "must-not-echo"),
        ]
        for mutate in mutations:
            actor = copy.deepcopy(self.study["cells"][0]["actors"][0])
            mutate(actor)
            with self.assertRaises(r.InvalidInput):
                r.actor(actor, 0, "a" * 64, Fraction(1000))

    def test_capped_short_window_skew_original_latency_progress_fairness(self):
        cell = self.study["cells"][0]
        cell["actors"][0]["capped"] = True
        cell["actors"][1]["monotonic_window_ms"] = 2999
        cell["actors"][2]["actual_start_ms"] = 1101
        for sample in cell["actors"][3]["samples"]:
            sample["compile"]["elapsed_ms"] = 901
        # Keep sequence/attempted exact while making one Python actor slower in completed work.
        cell["actors"][4]["samples"] = cell["actors"][4]["samples"][:10]
        cell["actors"][4]["attempted"] = 10
        result = r.reduce_study(self.study)
        first = result["cells"][0]
        self.assertFalse(first["original_gates_passed"])
        self.assertFalse(first["fairness"]["python"]["passed"])
        self.assertIn("compile-latency", first["actors"][3]["violations"])
        self.assertIn("progress", first["actors"][4]["violations"])
        self.assertEqual(first["start_skew_ms"], 101)
        self.assertFalse(result["numerical_criteria_satisfied"])

    def test_context_parity_not_trusted_passed_flag(self):
        self.study["cells"][0]["actors"][0]["samples"][0]["rendered_sha256"] = "b" * 64
        result = r.reduce_study(self.study)
        self.assertFalse(result["numerical_criteria_satisfied"])
        self.assertEqual(result["cells"][0]["actors"][0]["context_digest_mismatches"], 1)
        self.study["passed"] = True
        with self.assertRaises(r.InvalidInput):
            r.reduce_study(self.study)

    def test_json_duplicate_keys_nonfinite_depth_and_size_no_value_echo(self):
        for body in (
            b'{"secret":1,"secret":2}',
            b'{"x":NaN}',
            b'{"x":Infinity}',
            b"[" * 18 + b"0" + b"]" * 18,
            b"not-json-private",
        ):
            with self.assertRaises(r.InvalidInput) as caught:
                r.load_bytes(body)
            self.assertEqual(str(caught.exception), "invalid telemetry overhead input")
        with patch.object(r, "MAX_INPUT_BYTES", 3), self.assertRaises(r.InvalidInput):
            r.load_bytes(b"null")

    def test_short_extreme_decimal_exponents_refused_before_fraction(self):
        for token in ("1e1000000000", "1e-1000000000"):
            with patch.object(r, "Fraction", side_effect=AssertionError("must not allocate")):
                with self.assertRaises(r.InvalidInput):
                    r.load_bytes(('{"x":' + token + "}").encode())
                with self.assertRaises(r.InvalidInput):
                    r.number(Decimal(token))
            self.study["cells"][0]["actors"][0]["samples"][0]["compile"]["elapsed_ms"] = Decimal(token)
            with self.assertRaises(r.InvalidInput):
                r.reduce_study(self.study)

    def test_single_flight_impossible_sum_is_failed_not_favorable(self):
        row = self.study["cells"][0]["actors"][0]
        for sample in row["samples"]:
            sample["compile"]["elapsed_ms"] = 200
        stats, _, violations = r.actor(row, 0, "a" * 64, Fraction(1000))
        self.assertIn("single-flight-elapsed-exceeds-window", violations)
        self.assertEqual(stats["single_flight_excess_ms"], 360)

    def test_manifest_actor_paths_pins_and_complete_cli_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = copy.deepcopy(self.study)
            manifest["schema"] = "cigar.telemetry-overhead.manifest.v1"
            import hashlib

            for cell in manifest["cells"]:
                for slot, actor in enumerate(cell["actors"]):
                    body = json.dumps(actor).encode()
                    name = f"block-{cell['block']}-{cell['mode']}-slot-{slot:02d}.json"
                    (root / name).write_bytes(body)
                    cell["actors"][slot] = {
                        "file": name,
                        "bytes": len(body),
                        "sha256": hashlib.sha256(body).hexdigest(),
                    }
            source = root / "manifest.json"
            source.write_text(json.dumps(manifest))
            with patch("sys.argv", ["reduce", str(source), str(root / "report.json")]):
                self.assertEqual(r.main(), 0)
            report = json.loads((root / "report.json").read_bytes())
            self.assertTrue(report["numerical_criteria_satisfied"])
            self.assertFalse(report["overhead_qualified"])
            self.assertEqual(report["bootstrap"]["draws"], 10000)
            ref = manifest["cells"][0]["actors"][0]
            for bad in ("../secret", "/private/secret", "foreign.json"):
                ref["file"] = bad
                source.write_text(json.dumps(manifest))
                with patch("sys.argv", ["reduce", str(source), str(root / "rejected.json")]), patch("sys.stderr"):
                    self.assertEqual(r.main(), 2)
                self.assertFalse((root / "rejected.json").exists())
            cell = manifest["cells"][0]
            ref["file"] = f"block-{cell['block']}-{cell['mode']}-slot-00.json"
            raw = root / ref["file"]
            original = raw.read_bytes()
            raw.write_bytes(original + b" ")
            source.write_text(json.dumps(manifest))
            with patch("sys.argv", ["reduce", str(source), str(root / "rejected.json")]), patch("sys.stderr"):
                self.assertEqual(r.main(), 2)
            raw.unlink()
            raw.symlink_to(source.name)
            with patch("sys.argv", ["reduce", str(source), str(root / "rejected.json")]), patch("sys.stderr"):
                self.assertEqual(r.main(), 2)
            self.assertFalse((root / "rejected.json").exists())

    def test_cli_existing_output_never_overwritten_and_refusal_no_echo(self):
        with tempfile.TemporaryDirectory() as directory:
            source, output = Path(directory) / "input.json", Path(directory) / "output.json"
            source.write_bytes(b'{"secret":"do-not-echo"}')
            output.write_text("existing")
            with patch("sys.argv", ["reduce", str(source), str(output)]), patch("sys.stderr") as stderr:
                self.assertEqual(r.main(), 2)
                stderr.write.assert_any_call("telemetry overhead reduction refused")
            self.assertEqual(output.read_text(), "existing")
            # Exercise O_EXCL with a complete successful reduction result; never replace output.
            source.write_text(json.dumps(self.study))
            with (
                patch("sys.argv", ["reduce", str(source), str(output)]),
                patch.object(r, "reduce_study", return_value={"numerical_criteria_satisfied": True}),
                patch("sys.stderr"),
            ):
                self.assertEqual(r.main(), 2)
            self.assertEqual(output.read_text(), "existing")


if __name__ == "__main__":
    unittest.main()
