"""Focused new trace fixture, verifier and captured-copy admission tests."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import durable_logical_trace as trace
import durable_logical_trace_fixture as fixture
import durable_update_snapshot as snapshot
import store_state_evidence as decoder
import test_store_state_evidence as closed_fixture


def actor_record(variant="candidate"):
    updates = []
    for index, operation in enumerate(fixture.fixture()["updates"]):
        updates.append(
            {
                "label": operation["label"],
                "status": "ok",
                "before": {"version": operation["before"], "epoch": "a" * 64},
                "after": {"version": operation[variant + "_after"], "epoch": "a" * 64},
                "started_ns": str(index * 10),
                "finished_ns": str(index * 10 + 1),
                "native_application_bytes": 100 if variant == "candidate" else None,
            }
        )
    records = [
        {
            "label": label,
            "identity_integer_encoding": "decimal-string.v1",
            "status": "verified-development-evidence",
            "decoder": {
                "expected_state_matches": True,
                "input_stable": True,
                "sequence": sequence,
                "anchor_sequence": max(0, sequence - 3),
                "journal_records": min(sequence, 3),
            },
        }
        for label, sequence in zip(fixture.LABELS, fixture.SEQUENCES, strict=True)
    ]
    final = "7"
    restored = {
        "old_revision": {"version": final, "epoch": "a" * 64},
        "current_revision": {"version": final, "epoch": "b" * 64},
        "native_application_bytes": 100 if variant == "candidate" else None,
        "healthy_context": {
            "text": fixture.fixture()["inserted"]["text"],
            "citations": [
                {"node_id": "d", "source": "docs", "start_line": 3, "end_line": 3}
            ],
        },
        "withdrawn_dependency": {"code": "RequiredUnavailable", "dispatched": True},
        "old_cas": {"code": "Conflict", "dispatched": True},
        "old_grant": {"code": "Transport", "dispatched": False},
        "old_ticket": {"code": "AccessDenied", "dispatched": True},
    }
    return {
        "status": "ok",
        "owner_closed": True,
        "primary_mutation_retry": False,
        "setup": [None] * 5,
        "updates": updates,
        "snapshots": records,
        "restore": restored,
    }


class LogicalTraceTests(unittest.TestCase):
    def test_all_expectations_admit_actual_decoder_and_nonempty_order(self):
        for variant in ("reference", "candidate"):
            values = fixture.expectations(variant)
            self.assertEqual(tuple(values), fixture.LABELS)
            for label, expected in values.items():
                state = decoder.expected_projection(expected)
                if label == "initialized":
                    self.assertEqual(
                        (state["sources"], state["documents"], state["edges"]),
                        ([], [], {}),
                    )
                else:
                    self.assertEqual(
                        state["edges"]["a"], [["requires", "b"], ["contradicts", "c"]]
                    )
                    self.assertEqual(sum(map(len, state["edges"].values())), 4)

    def test_withdrawal_retains_owner_and_noop_versions_are_matched(self):
        reference, candidate = (
            fixture.expectations("reference"),
            fixture.expectations("candidate"),
        )
        for expected in (reference, candidate):
            deleted = expected["deleted"]["state"]
            self.assertNotIn("b", [item["id"] for item in deleted["documents"]])
            self.assertEqual(deleted["edge_owners"]["b"], "docs")
            self.assertEqual(deleted["sources"][1]["version"], 2)
        self.assertEqual(reference["noop"]["state"]["sources"][0]["version"], 7)
        self.assertEqual(candidate["noop"]["state"]["sources"][0]["version"], 7)
        self.assertEqual(reference["noop"], candidate["noop"])
        self.assertEqual(candidate["noop"], candidate["restored-closed"])

    def test_registered_mutations_and_unicode_line_contract(self):
        value = fixture.fixture()
        self.assertEqual(
            [item["kind"] for item in value["edges"]],
            ["requires", "supports", "contradicts"],
        )
        self.assertEqual(value["edges"][-1]["resulting"], {"docs": "4", "notes": "2"})
        self.assertEqual(value["updates"][0]["upserts"], [])
        self.assertEqual(value["updates"][2]["removed"], ["b"])
        self.assertEqual(
            value["updates"][-1]["upstream"], value["updates"][2]["upstream"]
        )
        self.assertIn("Ω\r\n", value["updated"]["text"])
        self.assertEqual(value["inserted"]["start_line"], 3)
        with self.assertRaisesRegex(ValueError, "UnsupportedTraceVariant"):
            fixture.expectations("unknown")

    def test_valid_conditional_actor_verifier_and_exact_dispositions(self):
        # Verifier-only fixtures; no claim that these fabricated records are copies.
        for variant in ("reference", "candidate"):
            trace.verify(actor_record(variant), variant)
        for field in ("withdrawn_dependency", "old_cas", "old_grant", "old_ticket"):
            value = actor_record()
            value["restore"][field]["dispatched"] = int(
                value["restore"][field]["dispatched"]
            )
            with self.assertRaisesRegex(ValueError, "TraceRefusalDisposition"):
                trace.verify(value, "candidate")

    def test_forged_counter_interval_retention_and_noop_refused(self):
        for mutate, code in (
            (
                lambda value: value["updates"][0].update(native_application_bytes=True),
                "TraceCounterType",
            ),
            (
                lambda value: value["restore"].update(native_application_bytes=None),
                "TraceCounterType",
            ),
            (
                lambda value: value["updates"][-1]["after"].update(version="8"),
                "TraceSourceRevision",
            ),
            (
                lambda value: value["updates"][0].update(started_ns=0),
                "TraceObservedInterval",
            ),
            (
                lambda value: value["snapshots"][2]["decoder"].update(sequence=True),
                "TraceRetentionSchedule",
            ),
        ):
            value = actor_record()
            mutate(value)
            with self.assertRaisesRegex(ValueError, code):
                trace.verify(value, "candidate")

    def test_missing_lifecycle_or_wrong_citation_refused(self):
        for mutate, code in (
            (lambda value: value.update(owner_closed=False), "TraceActorIncomplete"),
            (lambda value: value["snapshots"].pop(), "TraceSnapshotCoverage"),
            (
                lambda value: value["restore"]["healthy_context"].update(
                    text="counterfeit"
                ),
                "TraceRecoveredContext",
            ),
            (
                lambda value: value["restore"]["healthy_context"]["citations"][
                    0
                ].update(start_line=True),
                "TraceRecoveredCitation",
            ),
            (
                lambda value: value["restore"]["current_revision"].update(
                    epoch="a" * 64
                ),
                "TraceRecoveryAuthority",
            ),
        ):
            value = actor_record()
            mutate(value)
            with self.assertRaisesRegex(ValueError, code):
                trace.verify(value, "candidate")

    def test_accounting_refuses_divergent_standalone_record_before_open(self):
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory).resolve()
            target = case / "snapshot-initialized"
            target.mkdir()
            record = actor_record()
            with (target / "result.json").open("x") as handle:
                json.dump({"forged": True}, handle)
            with (case / "snapshot-helper-initialized.stdout").open("x") as handle:
                json.dump(record["snapshots"][0], handle)
            with (
                patch.object(
                    trace, "load_copy", side_effect=AssertionError("must not open")
                ),
                self.assertRaisesRegex(ValueError, "SnapshotRecordFidelity"),
            ):
                trace.account_case(case, record, "candidate")

    def test_same_bytes_replaced_after_capture_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            case = Path(directory).resolve()
            source = case / "store"
            source.mkdir()
            state = {
                "domain": fixture.DOMAIN,
                "prior_epoch": "a" * 64,
                "captured_at_ms": 1,
                "graph_revision": 0,
                "sources": [],
                "documents": [],
                "edges": {},
                "edge_owners": {},
            }
            database = source / "broker.sqlite3"
            closed_fixture.create(
                database,
                state,
                event_transform=lambda _: decoder.encoded(
                    {
                        "operation": "initialize",
                        "epoch": "a" * 64,
                        "expected": {},
                        "resulting": {},
                    }
                ),
            )
            request = {
                "database": str(database),
                "output": str(case / "snapshot-initialized"),
                "label": "initialized",
                "expected": fixture.expectations("candidate")["initialized"],
                "quiescence": {
                    "primary_status": "ok",
                    "reads_drained": True,
                    "proofs_drained": True,
                    "next_mutation_blocked": True,
                },
            }
            captured = snapshot.snapshot(request)
            self.assertEqual(captured["status"], "verified-development-evidence")
            for suffix, value in (("config.json", request), ("stdout", captured)):
                with (case / ("snapshot-helper-initialized." + suffix)).open(
                    "x"
                ) as handle:
                    json.dump(value, handle)
            copied = case / "snapshot-initialized/broker.sqlite3"
            replacement = copied.with_suffix(".replacement")
            replacement.write_bytes(copied.read_bytes())
            replacement.replace(copied)
            raw = actor_record()
            raw["snapshots"][0] = captured
            with self.assertRaisesRegex(
                ValueError, "SnapshotCapturedFileIdentityMismatch"
            ):
                trace.account_case(case, raw, "candidate")

    def test_input_membership_and_runtime_alias_changes_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, frozen, sdk = (root / name for name in ("source", "frozen", "sdk"))
            for path in (source, frozen, sdk):
                path.mkdir()
            for name in trace.SOURCES:
                (source / name).write_bytes(b"source")
                (frozen / name).write_bytes(b"source")
            runtime, alias, other = root / "runtime", root / "alias", root / "other"
            runtime.write_bytes(b"same")
            other.write_bytes(b"same")
            alias.symlink_to(runtime)
            bindings = {
                "python": str(alias),
                "node": str(runtime),
                "variants": {
                    variant: {
                        "worker": str(runtime),
                        "python_sdk": str(sdk),
                        "node_sdk": str(sdk),
                    }
                    for variant in ("reference", "candidate")
                },
            }
            path = root / "bindings.json"
            path.write_text(json.dumps(bindings))
            before = trace.input_identity(path, bindings, source, frozen)
            (sdk / "added.pyc").write_bytes(b"extra")
            self.assertNotEqual(
                before, trace.input_identity(path, bindings, source, frozen)
            )
            before = trace.input_identity(path, bindings, source, frozen)
            alias.unlink()
            alias.symlink_to(other)
            self.assertNotEqual(
                before, trace.input_identity(path, bindings, source, frozen)
            )

    def test_missing_no_bytecode_environment_refuses_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            bindings = root / "bindings.json"
            bindings.write_text("{}")
            with (
                patch.dict("os.environ", {}, clear=True),
                patch.object(
                    trace, "run_actor", side_effect=AssertionError("must not launch")
                ),
                self.assertRaisesRegex(ValueError, "NoBytecodeEnvironmentRequired"),
            ):
                trace.run(bindings, root / "new-output")
            self.assertFalse((root / "new-output").exists())


if __name__ == "__main__":
    unittest.main()
