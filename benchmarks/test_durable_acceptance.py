"""Focused preparation checks; synthetic files are never launched as SDKs/workers."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import durable_acceptance as acceptance
import durable_acceptance_fixture as fixture
import durable_update_producer as producer
import store_state_evidence as decoder


class AcceptancePreparationTests(unittest.TestCase):
    def setUp(self):
        self.owner = tempfile.TemporaryDirectory()
        self.addCleanup(self.owner.cleanup)
        self.root = Path(self.owner.name).resolve()
        self.bindings = {
            "python": str(self.root / "python"),
            "node": str(self.root / "node"),
            "variants": {},
        }
        for name in ("python", "node"):
            (self.root / name).write_bytes(name.encode())
        for variant in ("reference", "candidate"):
            directory = self.root / variant
            directory.mkdir()
            (directory / "module").write_bytes(variant.encode())
            worker = directory / "worker"
            worker.write_bytes((variant + "-worker").encode())
            self.bindings["variants"][variant] = {
                "worker": str(worker),
                "python_sdk": str(directory),
                "node_sdk": str(directory),
            }
        self.path = self.root / "bindings.json"
        self.path.write_bytes(fixture.encoded(self.bindings))

    def prepared(self):
        output = self.root / "study"
        acceptance.prepare(self.path, output)
        return output, acceptance.verify_registration(output)

    def test_runtime_executable_role_has_separate_bounded_size(self):
        runtime = self.root / "python"
        runtime.write_bytes(b"r" * 48)
        with (
            patch.object(acceptance, "MAX_FILE", 32),
            patch.object(acceptance, "MAX_RUNTIME_FILE", 64),
        ):
            self.assertEqual(
                acceptance.inventory(self.bindings)["runtimes"]["python"]["resolved"][
                    "bytes"
                ],
                48,
            )
            with self.assertRaisesRegex(ValueError, "InputSizeBound"):
                acceptance.binding(runtime)
            with self.assertRaisesRegex(ValueError, "GeneratedFileSizeBound"):
                acceptance.write(
                    self.root / "too-large.json", {"body": "x" * 40}, maximum=32
                )
            oversized_sdk = self.root / "candidate" / "oversized"
            oversized_sdk.write_bytes(b"s" * 48)
            with self.assertRaisesRegex(ValueError, "InputSizeBound"):
                acceptance.inventory(self.bindings)
            oversized_sdk.unlink()
            runtime.write_bytes(b"r" * 65)
            with self.assertRaisesRegex(ValueError, "InputSizeBound"):
                acceptance.inventory(self.bindings)
            for maximum in (True, 65, 32.0):
                with self.assertRaisesRegex(ValueError, "BindingMaximumRequired"):
                    acceptance.binding(runtime, maximum=maximum)

    def test_actual_preparation_emits_256_cases_with_balanced_pairs(self):
        output, manifest = self.prepared()
        self.assertTrue(
            json.loads((output / "preparation-result.json").read_text())[
                "preparation_complete"
            ]
        )
        self.assertEqual(len(manifest["cases"]), 256)
        cells = {}
        for item in manifest["cases"]:
            config = json.loads(Path(item["config"]["path"]).read_text())
            cell = (
                config["documents"],
                config["runtime"],
                config["workload"],
                config["cohort"],
            )
            cells.setdefault(cell, []).append(config["variant"])
        self.assertEqual(len(cells), 128)
        self.assertTrue(
            all(
                set(variants) == {"candidate", "reference"}
                for variants in cells.values()
            )
        )
        self.assertFalse(manifest["execution_available"])
        self.assertFalse(manifest["release_qualified"])
        self.assertIn("hardware not observed", manifest["environment_binding_kind"])

    def test_seed_order_is_deterministic_balanced_and_not_success_sorted(self):
        _, first = self.prepared()
        other = self.root / "other"
        acceptance.prepare(self.path, other)
        second = acceptance.verify_registration(other)
        self.assertEqual(
            [case["name"] for case in first["cases"]],
            [case["name"] for case in second["cases"]],
        )
        starting = [first["cases"][i]["variant"] for i in range(0, 256, 2)]
        self.assertEqual(starting.count("reference"), 64)
        self.assertEqual(starting.count("candidate"), 64)

    def test_10000_fixture_configs_are_compact_and_corpus_is_not_duplicated(self):
        output, manifest = self.prepared()
        self.assertEqual(len(list((output / "fixtures").glob("*.corpus.jsonl"))), 8)
        for item in manifest["cases"]:
            self.assertLess(item["config"]["bytes"], acceptance.MAX_CONFIG)
            config = json.loads(Path(item["config"]["path"]).read_text())
            self.assertNotIn("documents", config["fixture_inputs"])
        largest = fixture.recipe(10000, "one-percent")
        self.assertEqual(largest["delta_width"], 100)
        self.assertLess(len(fixture.encoded(largest)), 2048)

    def test_expected_recipe_derives_nonempty_full_states_and_exact_versions(self):
        for count in fixture.COUNTS:
            for workload in fixture.WORKLOADS:
                value = fixture.recipe(count, workload)
                before = decoder.expected_projection(
                    fixture.expected_state(value, "durable-acceptance-test", 0)
                )
                after = decoder.expected_projection(
                    fixture.expected_state(value, "durable-acceptance-test", 38)
                )
                self.assertEqual(len(after["documents"]), count)
                self.assertEqual(after["edges"], before["edges"])
                self.assertEqual(sum(map(len, after["edges"].values())), 4)
                versions = {
                    source["source"]: source["version"] for source in after["sources"]
                }
                self.assertEqual(
                    versions[value["target_source"]],
                    value["seed_versions"][value["target_source"]] + 38,
                )
                self.assertEqual(after["edge_owners"], before["edge_owners"])

    def test_recipe_plain_types_and_extra_fields_are_refused(self):
        for field, value in (
            ("delta_width", True),
            ("documents", 100.0),
            ("small_documents", 20.0),
        ):
            bad = fixture.recipe(100, "small-source")
            bad[field] = value
            with self.assertRaises(ValueError):
                fixture.corpus(bad)
        bad = fixture.recipe(100, "small-source")
        bad["seed_versions"]["small"] = 4.0
        with self.assertRaisesRegex(ValueError, "CanonicalRecipeRequired"):
            fixture.corpus(bad)
        with self.assertRaises(ValueError):
            fixture.expected_state(
                fixture.recipe(100, "small-source"), "durable-acceptance-test", True
            )

    def test_intents_reject_counterforgery_reordering_and_unknown_phases(self):
        value = fixture.recipe(1000, "one-percent")
        schedule = fixture.intents(value)
        self.assertIs(fixture.normalize_intents(value, schedule), schedule)
        self.assertEqual([entry["phase"] for entry in schedule].count("pressure"), 12)
        for index, key, replacement in (
            (0, "index", False),
            (3, "phase", "pretend-pressure"),
            (4, "after", 99),
        ):
            bad = fixture.intents(value)
            bad[index][key] = replacement
            with self.assertRaisesRegex(ValueError, "CanonicalIntentScheduleRequired"):
                fixture.normalize_intents(value, bad)
        with self.assertRaises(ValueError):
            fixture.normalize_intents(value, list(reversed(schedule)))

    def test_output_inside_checkout_sdk_relative_or_existing_is_refused(self):
        checkout = self.root / "checkout"
        checkout.mkdir()
        for output, code in (
            (checkout / "study", "OutputInsideSourceCheckout"),
            (self.root / "reference" / "study", "OutputInsideSelectedSdk"),
            (Path("relative"), "CanonicalFreshOutputParentRequired"),
            (self.root / "reference", "FreshOutputRequired"),
        ):
            with self.assertRaisesRegex(ValueError, code):
                acceptance.admit_output(output, self.bindings, checkout)

    def test_symlink_inputs_and_duplicate_secret_or_extra_bindings_are_refused(self):
        link = self.root / "link"
        link.symlink_to(self.path)
        with self.assertRaisesRegex(ValueError, "CanonicalInputRequired"):
            acceptance.prepare(link, self.root / "no-study")
        for payload in (b'{"python":1,"python":2}', b"[]"):
            with self.assertRaises(ValueError):
                acceptance.decode(payload)
        bad = dict(self.bindings, secret="never-used")
        with self.assertRaisesRegex(ValueError, "ClosedBindingsRequired"):
            acceptance.inventory(bad)
        (self.root / "reference" / "link").symlink_to(self.path)
        with self.assertRaises(ValueError):
            acceptance.inventory(self.bindings)

    def test_existing_registration_is_never_overwritten(self):
        output, _ = self.prepared()
        prior = (output / "registration.json").read_bytes()
        with self.assertRaisesRegex(ValueError, "FreshOutputRequired"):
            acceptance.prepare(self.path, output)
        self.assertEqual((output / "registration.json").read_bytes(), prior)

    def test_inventory_limits_and_new_file_membership_refuse(self):
        with patch.object(acceptance, "MAX_SDK_FILES", 1):
            with self.assertRaisesRegex(ValueError, "SdkInventoryBound"):
                acceptance.inventory(self.bindings)
        with patch.object(acceptance, "MAX_SDK_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "SdkInventoryBound"):
                acceptance.inventory(self.bindings)
        output, _ = self.prepared()
        (self.root / "candidate" / "new-module").write_bytes(b"drift")
        with self.assertRaisesRegex(ValueError, "SdkRuntimeMembershipChanged"):
            acceptance.verify_registration(output)

    def test_generated_content_membership_and_binding_types_refuse(self):
        output, manifest = self.prepared()
        extra = output / "unregistered"
        extra.write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "GeneratedMembershipChanged"):
            acceptance.verify_registration(output)
        extra.unlink()
        config = Path(manifest["cases"][0]["config"]["path"])
        config.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "RegisteredFileChanged"):
            acceptance.verify_registration(output)

    def test_cli_prepare_dispatch_and_execution_refusal_preserve_defaults(self):
        common = [
            "producer",
            "--bindings",
            str(self.path),
            "--output",
            str(self.root / "cli-study"),
        ]
        with (
            patch(
                "sys.argv",
                common + ["--profile", "durable-acceptance", "--prepare-only"],
            ),
            patch.object(acceptance, "prepare") as prepared,
        ):
            producer.main()
            prepared.assert_called_once()
        with patch("sys.argv", common + ["--profile", "durable-acceptance"]):
            with self.assertRaisesRegex(ValueError, "AcceptanceExecutionUnavailable"):
                producer.main()
        self.assertFalse((self.root / "cli-study").exists())
        with patch("sys.argv", common), patch.object(producer, "run") as default:
            producer.main()
            default.assert_called_once_with(
                self.path, self.root / "cli-study", [100], 1500
            )
        with patch("sys.argv", common + ["--prepare-only"]):
            with self.assertRaises(ValueError):
                producer.main()

    def test_manifest_duplicate_omitted_reordered_and_unbound_cases_refuse(self):
        output, manifest = self.prepared()
        original_files = {
            item["path"]: Path(item["path"]).read_bytes()
            for item in manifest["generated_files"]
        }
        original_manifest = (output / "registration.json").read_bytes()
        for kind, code in (
            ("duplicate", "OrderedPairedCaseRequired"),
            ("omitted", "CompleteAcceptanceMatrixRequired"),
            ("order", "OrderedPairedCaseRequired"),
            ("unbound", "OrderedPairedCaseRequired"),
        ):
            altered = json.loads(original_manifest)
            if kind == "duplicate":
                altered["cases"] = [altered["cases"][0]] * 256
            elif kind == "omitted":
                altered["cases"].pop()
            elif kind == "order":
                altered["cases"][0], altered["cases"][1] = (
                    altered["cases"][1],
                    altered["cases"][0],
                )
            else:
                altered["cases"][0]["config"]["path"] = str(
                    output / "cases" / "unbound.expected-recipe.json"
                )
            (output / "registration.json").write_bytes(fixture.encoded(altered))
            with self.assertRaisesRegex(ValueError, code):
                acceptance.verify_registration(output)
            self.assertTrue(
                all(
                    Path(path).read_bytes() == body
                    for path, body in original_files.items()
                )
            )
        (output / "registration.json").write_bytes(original_manifest)
        acceptance.verify_registration(output)

    def test_closed_manifest_types_and_binding_counters_refuse_before_paths(self):
        output, _ = self.prepared()
        original = (output / "registration.json").read_bytes()
        for field, replacement, code in (
            ("cases", "not-a-list", "CompleteAcceptanceMatrixRequired"),
            ("case_count", True, "CompleteAcceptanceMatrixRequired"),
            ("generated_files", ["not-a-binding"], "StrictFileBindingRequired"),
            ("inputs", [], "CompleteAcceptanceMatrixRequired"),
        ):
            altered = json.loads(original)
            altered[field] = replacement
            (output / "registration.json").write_bytes(fixture.encoded(altered))
            with self.assertRaisesRegex(ValueError, code):
                acceptance.verify_registration(output)
        altered = json.loads(original)
        altered["generated_files"][0]["bytes"] = True
        (output / "registration.json").write_bytes(fixture.encoded(altered))
        with self.assertRaisesRegex(ValueError, "StrictFileBindingRequired"):
            acceptance.verify_registration(output)


if __name__ == "__main__":
    unittest.main()
