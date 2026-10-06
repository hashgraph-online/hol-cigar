"""Nonempty schedule admission/owner lifecycle; no SDK or native processes."""

import copy
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from durable_graph_phase_fixture import (
    PHASES,
    SEQUENCES,
    expectations,
    fixture,
    relation_owners,
)
from store_state_evidence import expected_projection


class GraphPhaseTests(unittest.TestCase):
    def test_complete_expectations_admit_and_preserve_native_kind_order(self):
        states = expectations(fixture())
        self.assertEqual(tuple(states), PHASES)
        for value in states.values():
            expected_projection(value)
            self.assertTrue(value["state"]["edges"])
        self.assertEqual(
            states["withdrawn"]["state"]["edges"]["a"],
            [["requires", "b"], ["contradicts", "d"]],
        )
        self.assertEqual(SEQUENCES, (8, 11, 13, 14))

    def test_withdrawal_tombstone_and_last_reference_ownership(self):
        prior = {"a": "left", "b": "right", "c": "left", "d": "independent"}
        docs = {
            "a": {"source": "left"},
            "c": {"source": "left"},
            "d": {"source": "independent"},
        }
        last_edge = {
            "a": {("contradicts", "d")},
            "c": {("supports", "b")},
            "d": {("contradicts", "a")},
        }
        self.assertEqual(relation_owners(last_edge, prior, docs)["b"], "right")
        final_edge = {"a": {("contradicts", "d")}, "d": {("contradicts", "a")}}
        self.assertNotIn("b", relation_owners(final_edge, prior, docs))
        withdrawn = expectations(fixture())["withdrawn"]["state"]
        self.assertEqual(
            next(
                source["version"]
                for source in withdrawn["sources"]
                if source["source"] == "right"
            ),
            2,
        )
        self.assertNotIn("b", {doc["id"] for doc in withdrawn["documents"]})
        self.assertEqual(withdrawn["edge_owners"]["b"], "right")

    def test_reassignment_only_becomes_relation_owner_on_new_edge(self):
        states = expectations(fixture())
        self.assertEqual(
            states["reassigned"]["state"]["edge_owners"],
            {"a": "left", "d": "independent"},
        )
        self.assertEqual(states["updated"]["state"]["edge_owners"]["b"], "replacement")
        self.assertEqual(
            next(
                doc["source"]
                for doc in states["reassigned"]["state"]["documents"]
                if doc["id"] == "b"
            ),
            "replacement",
        )
        self.assertEqual(states["updated"], states["restored-closed"])

    def test_schedule_tampering_refused_without_observed_revision_inputs(self):
        for mutate in (
            lambda value: value["operations"][0]["documents"][0].update(text="forged"),
            lambda value: value["operations"][7]["after"].update(left=99),
            lambda value: value["operations"][8].update(present=True),
            lambda value: value["operations"][11]["provenance"].update(
                authority="forged"
            ),
        ):
            value = copy.deepcopy(fixture())
            mutate(value)
            with self.assertRaisesRegex(ValueError, "UnregisteredGraphSchedule"):
                expectations(value)

    def test_missing_relation_owner_refused(self):
        with self.assertRaisesRegex(ValueError, "RelationOwnerUnavailable"):
            relation_owners(
                {"a": {("requires", "missing")}}, {}, {"a": {"source": "left"}}
            )

    def valid_actor(self):
        labels = [
            "scope-withdrawn",
            "withdrawn-required",
            "hijack",
            "last-reference-hijack",
            "scope-reassigned",
            "scope-updated",
            "scope-restored-closed",
            "old-cas",
            "old-grant",
            "old-ticket",
        ]
        refusals = []
        for label in labels:
            code = (
                "Conflict"
                if label == "old-cas"
                else "Transport"
                if label == "old-grant"
                else "AccessDenied"
                if label in ("hijack", "last-reference-hijack", "old-ticket")
                else "RequiredUnavailable"
            )
            refusals.append(
                {
                    "label": label,
                    "code": code,
                    "dispatched": False if code == "Transport" else True,
                }
            )
        states = expectations(fixture())

        def blocks(label):
            return {
                doc["id"]: {
                    "text": doc["text"],
                    "citation": {
                        "node_id": doc["id"],
                        "source": doc["source"],
                        "start_line": 3,
                        "end_line": 3 + len(doc["text"].splitlines()) - 1,
                    },
                }
                for doc in states[label]["state"]["documents"]
            }

        initial = {
            name: {"version": str(version), "epoch": "a" * 64}
            for name, version in {
                "independent": 2,
                "left": 4,
                "replacement": 0,
                "right": 2,
            }.items()
        }
        return {
            "hijack_revisions": {"before": initial, "after": copy.deepcopy(initial)},
            "last_reference_revisions": {
                name: {"version": str(version), "epoch": "a" * 64}
                for name, version in {
                    "independent": 2,
                    "left": 5,
                    "replacement": 0,
                    "right": 2,
                }.items()
            },
            "reassigned_context": blocks("reassigned"),
            "updated_context": blocks("updated"),
            "status": "ok",
            "owner_closed": True,
            "operations": [
                {
                    "index": i,
                    "revisions": {
                        name: {"version": str(version)}
                        for name, version in op["after"].items()
                    },
                }
                for i, op in enumerate(fixture()["operations"])
            ],
            "refusals": refusals,
            "snapshots": [
                {
                    "label": label,
                    "status": "verified-development-evidence",
                    "identity_integer_encoding": "decimal-string.v1",
                    "decoder": {
                        "sequence": seq,
                        "anchor_sequence": seq - 3,
                        "journal_records": 3,
                        "expected_state_matches": True,
                        "input_stable": True,
                    },
                }
                for label, seq in zip(PHASES, SEQUENCES, strict=True)
            ],
            "restore": {
                "context": blocks("updated"),
                "old_revision": {"version": "8", "epoch": "a" * 64},
                "current_revision": {"version": "8", "epoch": "b" * 64},
            },
        }

    def test_complete_actor_witness_admission(self):
        from durable_graph_phase import verify

        verify(self.valid_actor(), expectations(fixture()))

    def test_counterfeit_refusal_retention_and_authority_refused(self):
        from durable_graph_phase import verify

        for mutate in (
            lambda value: value["refusals"][2].update(code="Transport"),
            lambda value: value["refusals"][2].update(dispatched=1),
            lambda value: value["snapshots"][1]["decoder"].update(sequence=8),
            lambda value: value["restore"]["current_revision"].update(epoch="a" * 64),
            lambda value: value["operations"].pop(),
        ):
            raw = self.valid_actor()
            mutate(raw)
            with self.assertRaises(ValueError):
                verify(raw, expectations(fixture()))

    def test_missing_mid_reference_or_context_witness_refused(self):
        from durable_graph_phase import verify

        for mutate in (
            lambda value: value.pop("last_reference_revisions"),
            lambda value: value["hijack_revisions"]["after"]["right"].update(
                version="3"
            ),
            lambda value: value["updated_context"]["a"].update(text="forged"),
            lambda value: value["restore"]["context"].pop("d"),
        ):
            raw = self.valid_actor()
            mutate(raw)
            with self.assertRaises((ValueError, KeyError)):
                verify(raw, expectations(fixture()))

    def test_actual_cli_rejects_graph_nondefault_count_seed_and_unknown_profile(self):
        import durable_update_producer as producer

        for flags in (
            ["--profile", "nonempty-graph", "--counts", "2"],
            ["--profile", "nonempty-graph", "--seed", "1"],
            ["--profile", "unknown"],
        ):
            with (
                patch(
                    "sys.argv",
                    [
                        "producer",
                        "--bindings",
                        "/private/tmp/unopened-bindings.json",
                        "--output",
                        "/private/tmp/uncreated-graph-study",
                        *flags,
                    ],
                ),
                patch("durable_graph_phase.run") as graph,
                patch.object(producer, "run") as edgefree,
            ):
                with self.assertRaises((ValueError, SystemExit)):
                    producer.main()
                graph.assert_not_called()
                edgefree.assert_not_called()

    def temporary_inputs(self, directory):
        from durable_graph_phase import SOURCES

        root = Path(directory).resolve()
        source, frozen, sdk = root / "source", root / "frozen", root / "sdk"
        for path in (source, frozen, sdk):
            path.mkdir()
        for name in SOURCES:
            (source / name).write_text("synthetic source")
            (frozen / name).write_text("synthetic source")
        first, second, alias = root / "first", root / "second", root / "runtime"
        first.write_text("same runtime bytes")
        second.write_text("same runtime bytes")
        alias.symlink_to(first)
        worker, selected = root / "worker", root / "bindings.json"
        worker.write_text("synthetic worker")
        selected.write_text("synthetic binding")
        bindings = {
            "python": str(alias),
            "node": str(first),
            "variants": {
                "reference": {
                    "worker": str(worker),
                    "python_sdk": str(sdk),
                    "node_sdk": str(sdk),
                }
            },
        }
        return selected, bindings, source, frozen, sdk, alias, second

    def test_added_sdk_member_changes_recomputed_identity(self):
        from durable_graph_phase import input_identity

        with tempfile.TemporaryDirectory() as directory:
            selected, bindings, source, frozen, sdk, _, _ = self.temporary_inputs(
                directory
            )
            initial = input_identity(selected, bindings, source, frozen)
            (sdk / "added.py").write_text("new SDK member")
            self.assertNotEqual(
                input_identity(selected, bindings, source, frozen), initial
            )

    def test_runtime_alias_retarget_changes_identity_even_equal_bytes(self):
        from durable_graph_phase import input_identity

        with tempfile.TemporaryDirectory() as directory:
            selected, bindings, source, frozen, _, alias, second = (
                self.temporary_inputs(directory)
            )
            initial = input_identity(selected, bindings, source, frozen)
            alias.unlink()
            alias.symlink_to(second)
            changed = input_identity(selected, bindings, source, frozen)
            self.assertNotEqual(changed, initial)
            self.assertNotEqual(
                changed["runtime_selectors"], initial["runtime_selectors"]
            )

    def test_finalizer_preserves_primary_exception_and_failed_receipt(self):
        from durable_graph_phase import finalize
        import json

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            result = {"passed": False, "error": "PrimaryActorFailure"}

            def failed_stability():
                raise FileNotFoundError("missing bound input")

            with self.assertRaisesRegex(RuntimeError, "PrimaryActorFailure"):
                try:
                    raise RuntimeError("PrimaryActorFailure")
                finally:
                    finalize(output, result, failed_stability)
            saved = json.loads((output / "result.json").read_text())
            self.assertEqual(saved["error"], "PrimaryActorFailure")
            self.assertIs(saved["inputs_stable"], False)
            self.assertEqual(saved["stability_error_class"], "FileNotFoundError")

    def test_output_admission_rejects_sdk_checkout_relative_and_existing(self):
        from durable_graph_phase import admit_output

        with tempfile.TemporaryDirectory() as directory:
            selected, bindings, checkout, _, sdk, _, _ = self.temporary_inputs(
                directory
            )
            valid = Path(directory).resolve() / "new-output"
            admit_output(valid, bindings, checkout)
            self.assertFalse(valid.exists())
            for output, code in (
                (sdk / "new-output", "OutputInsideSelectedSdk"),
                (checkout / "new-output", "OutputInsideSourceCheckout"),
                (selected, "FreshOutputRequired"),
                (Path("relative-output"), "CanonicalFreshOutputParentRequired"),
            ):
                with self.assertRaisesRegex(ValueError, code):
                    admit_output(output, bindings, checkout)
                self.assertFalse((sdk / "new-output").exists())
                self.assertFalse((checkout / "new-output").exists())

    def test_exact_final_versions_and_document_bytes(self):
        final = expectations(fixture())["updated"]["state"]
        self.assertEqual(
            {item["source"]: item["version"] for item in final["sources"]},
            {"independent": 2, "left": 8, "replacement": 1, "right": 2},
        )
        self.assertEqual(
            next(doc["text"] for doc in final["documents"] if doc["id"] == "a"),
            "Updated Ω\r\nline two\r\n",
        )
        self.assertTrue(all(doc["start_line"] == 3 for doc in final["documents"]))


if __name__ == "__main__":
    unittest.main()
