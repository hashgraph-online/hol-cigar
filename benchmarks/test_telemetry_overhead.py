"""Structural protocol contracts only: no native worker/provider/study admission."""

import ast
import hashlib
import json
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import telemetry_candidate as candidate
import telemetry_overhead as coordinator
import telemetry_overhead_actor as actor
import telemetry_overhead_meter as meter
import telemetry_overhead_support as support


class Contracts(unittest.TestCase):
    def test_candidate_refuses_alternate_internally_consistent_reference(self):
        reduction = coordinator.reduction
        registration = {"seed": 17, "order": reduction.treatment_order(17),
                        "fixture_sha256": reduction.FIXTURE_SHA256, "slots": list(reduction.SLOTS),
                        "expected_rendered_sha256": ["0" * 64] * 12}
        coordinator.validate_registration(registration)
        with self.assertRaisesRegex(ValueError, "UnregisteredCandidateStudy"):
            candidate.check_registration(registration)

    def test_python_actor_does_not_open_a_partially_published_block_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = actor.Actor.__new__(actor.Actor)
            client.directory = Path(tmp).resolve()
            client.client = Mock()
            client.client.diagnostics.return_value = {"last_call": None}
            client.diagnostics = Mock(return_value={"in_flight": 1, "state": "ready"})
            client.trace = {"blocked": None}
            client.intervals = []
            path = client.directory / "blocked.json"
            path.write_bytes(b"{")
            client.observed(lambda: None, 0, "compile")
            self.assertIsNone(client.trace["blocked"])
            path.write_bytes(b'{"callback_entered_ns": "2"}')
            (client.directory / "blocked.ready").touch()
            client.observed(lambda: None, 0, "forget")
            self.assertEqual(client.trace["blocked"], {"callback_entered_ns": "2"})

    def test_python_actor_error_has_no_exception_message_or_filename(self):
        try:
            raise OSError("sensitive detail")
        except OSError as error:
            frame = actor.failure_frame(error)
        claim = coordinator.parse_actor_failure_frame(frame)
        self.assertEqual(claim["type"], "OSError")
        self.assertNotIn("sensitive", json.dumps(claim))
        self.assertNotIn(__file__, json.dumps(claim))
        claim["frames"][0]["role"] = "node-actor"
        with self.assertRaises(ValueError):
            coordinator.parse_actor_failure_frame({"status": "actor-failed", "witness": claim})

    def test_actor_failure_closed_parser_refuses_unbounded_or_private_fields(self):
        witness = {
            "schema": "cigar.telemetry-overhead.actor-failure.v1",
            "phase": "barrier",
            "type": "Error",
            "frames": [{"role": "node-actor", "line": 123}],
            "frames_capped": False,
            "source_scope": "sanitized-rendered-stack-claim",
        }
        frame = {"status": "actor-failed", "witness": witness}
        self.assertEqual(coordinator.parse_actor_failure_frame(frame), witness)
        self.assertIsNone(coordinator.parse_actor_failure_frame({"status": "actor-failed"}))
        for update in (
            {"message": "private"},
            {"phase": "private"},
            {"frames": [{"role": "node-actor", "line": True}]},
            {"frames": witness["frames"] * 9},
            {"source_scope": "authenticated-traceback"},
        ):
            with self.subTest(keys=list(update)), self.assertRaises(ValueError):
                coordinator.parse_actor_failure_frame({"status": "actor-failed", "witness": {**witness, **update}})

    def test_actor_failure_receive_preserves_reason_and_sanitized_claim(self):
        witness = {
            "schema": "cigar.telemetry-overhead.actor-failure.v1",
            "phase": "barrier",
            "type": "SnapshotRace",
            "frames": [{"role": "node-actor", "line": 123}],
            "frames_capped": False,
            "source_scope": "sanitized-rendered-stack-claim",
        }
        consumer = coordinator.Consumer.__new__(coordinator.Consumer)
        consumer.budget = Mock()
        consumer.budget.seconds.return_value = 1
        consumer.failure = None
        consumer.replies = Mock()
        consumer.replies.get.return_value = {"status": "actor-failed", "witness": witness}
        with self.assertRaises(ValueError) as caught:
            consumer.receive()
        self.assertEqual(str(caught.exception), "OverheadActorFailed")
        self.assertEqual(caught.exception.actor_failure_witness, witness)
        consumer.budget.check.assert_called_once()

    def test_ns_strings_roundtrip_without_js_safe_integer_assumption(self):
        value = 18_000_000_000_000_001
        self.assertEqual(support.tick(str(value)), value)
        self.assertEqual(json.loads(support.encoded({"begin_ns": value}))["begin_ns"], str(value))
        for bad in (True, -1, 1.5, "01", "-1", "1e9", "1" * 21):
            with self.subTest(value=repr(bad)), self.assertRaises(ValueError):
                support.tick(bad)

    def test_first_failure_is_immutable_and_reuses_earlier_ledger(self):
        now = [100]
        publish = Mock(return_value=150)
        with (
            patch.object(support.time, "monotonic_ns", side_effect=lambda: now[0]),
            patch.object(support.signal, "setitimer"),
        ):
            budget = support.Budget(1, 1000, publish)
            first = budget.fail(ValueError())
            now[0] = 200
            self.assertIs(budget.fail(RuntimeError()), first)
            self.assertEqual(budget.limit(), 150)
            self.assertEqual(first["error_type"], "ValueError")
            publish.assert_called_once()

    def test_unreadable_existing_winner_allows_no_late_io(self):
        with patch.object(support.time, "monotonic_ns", return_value=100), patch.object(support.signal, "setitimer"):
            budget = support.Budget(1, 1000, Mock(side_effect=ValueError()))
            first = budget.fail(RuntimeError())
            self.assertLessEqual(budget.limit(), 100)
            self.assertEqual(first["ledger_error_type"], "ValueError")
            with self.assertRaises(TimeoutError):
                budget.check()

    def test_outer_adoption_does_not_grant_another_five_seconds(self):
        with patch.object(support.signal, "setitimer"):
            budget = support.Budget(1, 1000)
            budget.adopt({"failure_end_ns": "400", "error_type": "PriorFailure"})
            self.assertEqual(budget.limit(), 400)
            with self.assertRaises(ValueError):
                budget.adopt({"failure_end_ns": "500"})

    def test_causal_overlap_requires_whole_successful_native_call(self):
        rows = [{"begin_ns": "101", "end_ns": "110", "status": "ok"}]
        self.assertTrue(support.overlap("100", rows, "111"))
        self.assertFalse(support.overlap("105", rows, "111"))
        self.assertFalse(support.overlap("100", rows, "109"))
        rows[0]["status"] = "error"
        self.assertFalse(support.overlap("100", rows, "111"))
        rows[0]["begin_ns"] = True
        with self.assertRaises(ValueError):
            support.overlap("100", rows, "111")

    def test_actual_factory_configuration_does_not_fabricate_native_events(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plan = {
                "source": str(Path(__file__).parent),
                "python": {"provider_root": str(root)},
                "node": {"provider_package": str(root / "package.json")},
            }
            for runtime in ("python", "node"):
                folder = root / runtime
                folder.mkdir()
                path, pin = coordinator.factory_file(folder, "outage", runtime, plan, 2**63)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), pin["sha256"])
                body = path.read_text()
                self.assertNotIn(".record(", body)
                self.assertNotIn(".add(", body)
                self.assertIn("outage", body)
                self.assertIn(str(2**63), body)

    def test_same_fixture_and_python_context_check_whole_asts(self):
        root = Path(__file__).parent
        comparisons = [
            ("broker_load.py", "fixture", "telemetry_overhead.py", "fixture"),
            ("broker_load_actor.py", "check_context", "telemetry_overhead_actor.py", "check_context"),
        ]
        for source, old_name, target, new_name in comparisons:
            old = next(
                n
                for n in ast.parse((root / source).read_text()).body
                if isinstance(n, ast.FunctionDef) and n.name == old_name
            )
            new = next(
                n
                for n in ast.parse((root / target).read_text()).body
                if isinstance(n, ast.FunctionDef) and n.name == new_name
            )
            self.assertEqual(ast.dump(old, include_attributes=False), ast.dump(new, include_attributes=False))
        config = json.loads((root / "broker_load.v1.json").read_bytes())
        workload = coordinator.fixture(config, 12)
        self.assertEqual(len(workload["agents"]), 12)
        self.assertEqual(len(workload["documents"]["common"]), 128)
        for view in workload["agents"]:
            self.assertEqual(len(view["required_documents"]), 3)
            self.assertEqual(view["request"]["max_tokens"], 1024)
            self.assertTrue(all(len(d["text"].encode()) == 256 for d in view["required_documents"]))

    def test_registration_requires_whole_original_schedule(self):
        r = coordinator.reduction
        value = {
            "seed": 17,
            "order": r.treatment_order(17),
            "slots": list(r.SLOTS),
            "expected_rendered_sha256": ["a" * 64] * 12,
            "fixture_sha256": r.FIXTURE_SHA256,
        }
        coordinator.validate_registration(value)
        value["order"][0].reverse()
        with self.assertRaises(ValueError):
            coordinator.validate_registration(value)

    def test_provider_attribute_privacy_is_finite(self):
        self.assertEqual(
            meter.bounded_attributes({"cigar.operation": "compile", "cigar.outcome": "success"}),
            {"cigar.operation": "compile", "cigar.outcome": "success"},
        )
        for bad in ({"pid": "1"}, {"cigar.operation": "private query"}, {"cigar.outcome": True}):
            with self.assertRaises(ValueError):
                meter.bounded_attributes(bad)

    def test_treatment_settlement_distinguishes_timeout_from_recorded(self):
        def row(state="ready", reason=None, submitted=2, cleanup=False):
            return {
                "state": state,
                "reason": reason,
                "submitted": submitted,
                "cleanup_complete": cleanup,
                "in_flight": 0,
                "buffer": {"queued": 0},
            }

        before = row()
        healthy, closed = row(submitted=4), row("closed", cleanup=True)
        self.assertTrue(support.settle_receipt("healthy", before, healthy, closed, False))
        timeout = row("failed", "timeout")
        self.assertFalse(support.settle_receipt("outage", before, timeout, closed, False))
        self.assertTrue(support.settle_receipt("outage", before, timeout, closed, True))
        timeout["reason"] = "meter"
        self.assertFalse(support.settle_receipt("outage", before, timeout, closed, True))
        closed["in_flight"] = False
        with self.assertRaises(ValueError):
            support.settle_receipt("outage", before, timeout, closed, True)
        self.assertTrue(support.settle_receipt("disabled", None, None, None, False))

    def test_owned_output_exclusive_body_pin_and_bounded_reader(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "receipt.json"
            pin = support.publish(path, {"observed_ns": 2**54 + 1})
            self.assertEqual(support.read_json(path)["observed_ns"], str(2**54 + 1))
            self.assertEqual(support.authenticate(pin)["pin"], pin)
            with self.assertRaises(FileExistsError):
                support.publish(path, {"other": True})
            with self.assertRaises(ValueError):
                support.read_json(path, 1)
            path.write_text('{"x":1,"x":2}')
            with self.assertRaises(ValueError):
                support.read_json(path)
            path.write_text('{"x":NaN}')
            with self.assertRaises(ValueError):
                support.read_json(path)

    def test_mutable_snapshot_retry_is_explicit_bounded_and_not_a_new_clock(self):
        reader = Mock(side_effect=[support.SnapshotRace(), {"safe": True}])
        with patch.object(support, "_read_json", reader):
            self.assertEqual(support.read_json("aggregate.json", mutable_snapshot=True), {"safe": True})
            self.assertEqual(reader.call_count, 2)
        with patch.object(support, "_read_json", side_effect=support.SnapshotRace()) as reader:
            with self.assertRaises(support.SnapshotRace):
                support.read_json("aggregate.json", mutable_snapshot=True)
            self.assertEqual(reader.call_count, 3)
        with patch.object(support, "_read_json", side_effect=support.SnapshotRace()) as reader:
            with self.assertRaises(support.SnapshotRace):
                support.read_json("immutable-source.json")
            self.assertEqual(reader.call_count, 1)

    def test_mutable_snapshot_retries_atomic_replace_before_open_and_immutable_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target, replacement = root / "aggregate.json", root / "replacement.json"
            real_open = os.open
            for mutable in (True, False):
                with self.subTest(mutable=mutable):
                    target.write_text('{"version":"old"}')
                    replacement.write_text('{"version":"new"}')
                    acquired = []

                    def replacing_open(path, flags, *args, acquired=acquired, **kwargs):
                        if not acquired:
                            os.replace(replacement, target)
                        fd = real_open(path, flags, *args, **kwargs)
                        acquired.append(fd)
                        return fd

                    with patch.object(support.os, "open", side_effect=replacing_open) as opening:
                        if mutable:
                            self.assertEqual(support.read_json(target, mutable_snapshot=True), {"version": "new"})
                            self.assertEqual(opening.call_count, 2)
                        else:
                            with self.assertRaisesRegex(ValueError, "OverheadInputChanged"):
                                support.read_json(target)
                            self.assertEqual(opening.call_count, 1)
                    for fd in acquired:
                        with self.assertRaises(OSError):
                            os.fstat(fd)

    def test_mutable_snapshot_retries_unlinked_fd_during_read_with_real_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target, replacement = root / "aggregate.json", root / "replacement.json"
            target.write_text('{"version":"old"}')
            replacement.write_text('{"version":"new"}')
            real_read, real_open = os.read, os.open
            observed, acquired = [], []

            def tracking_open(path, flags, *args, **kwargs):
                fd = real_open(path, flags, *args, **kwargs)
                acquired.append(fd)
                return fd

            def replacing_read(fd, size):
                body = real_read(fd, size)
                if body and not observed:
                    before = os.fstat(fd)
                    os.replace(replacement, target)
                    after = os.fstat(fd)
                    observed.append((before, after))
                return body

            with (
                patch.object(support.os, "open", side_effect=tracking_open),
                patch.object(support.os, "read", side_effect=replacing_read),
            ):
                self.assertEqual(support.read_json(target, mutable_snapshot=True), {"version": "new"})
            self.assertEqual(len(acquired), 2)
            before, after = observed[0]
            self.assertEqual(before.st_ino, after.st_ino)
            self.assertEqual((before.st_nlink, after.st_nlink), (1, 0))
            self.assertNotEqual(support.identity(before), support.identity(after))
            for fd in acquired:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_mutable_snapshot_retries_replace_after_final_fstat_before_lexical_join(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target, replacement = root / "aggregate.json", root / "replacement.json"
            target.write_text('{"version":"old"}')
            replacement.write_text('{"version":"new"}')
            real_fstat, observations = os.fstat, []

            def replacing_fstat(fd):
                observed = real_fstat(fd)
                observations.append(observed)
                if len(observations) == 2:
                    # Return the genuine observation taken BEFORE this actual
                    # atomic replacement; the subsequent lexical join must fail.
                    os.replace(replacement, target)
                return observed

            with patch.object(support.os, "fstat", side_effect=replacing_fstat):
                self.assertEqual(support.read_json(target, mutable_snapshot=True), {"version": "new"})
            self.assertEqual(len(observations), 4)
            self.assertEqual(observations[0].st_ino, observations[1].st_ino)
            self.assertNotEqual(observations[1].st_ino, observations[2].st_ino)

    def test_mutable_snapshot_exhaustion_is_three_whole_reads_and_closes_every_fd(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "aggregate.json"
            target.write_text('{"version":0}')
            replacements = [root / str(index) for index in range(3)]
            for index, replacement in enumerate(replacements):
                replacement.write_text(json.dumps({"version": index + 1}))
            real_open, acquired = os.open, []

            def replacing_open(path, flags, *args, **kwargs):
                os.replace(replacements[len(acquired)], target)
                fd = real_open(path, flags, *args, **kwargs)
                acquired.append(fd)
                return fd

            with patch.object(support.os, "open", side_effect=replacing_open) as opening:
                with self.assertRaises(support.SnapshotRace):
                    support.read_json(target, mutable_snapshot=True)
                self.assertEqual(opening.call_count, 3)
            for fd in acquired:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_mutable_snapshot_invalid_opened_leaf_and_json_are_not_retried(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_open, real_read = os.open, os.read
            for kind in ("oversize", "symlink", "fifo"):
                with self.subTest(kind=kind):
                    target, replacement = root / (kind + ".json"), root / (kind + ".replacement")
                    target.write_text('{"safe":true}')
                    if kind == "oversize":
                        replacement.write_text("x" * 65)
                    elif kind == "symlink":
                        replacement.symlink_to(target.name)
                    else:
                        os.mkfifo(replacement, 0o600)
                    acquired = []

                    def invalid_open(
                        path, flags, *args, replacement=replacement, target=target, acquired=acquired, **kwargs
                    ):
                        self.assertTrue(flags & os.O_NOFOLLOW)
                        self.assertTrue(flags & os.O_NONBLOCK)
                        os.replace(replacement, target)
                        fd = real_open(path, flags, *args, **kwargs)
                        acquired.append(fd)
                        return fd

                    with (
                        patch.object(support.os, "open", side_effect=invalid_open) as opening,
                        patch.object(support.os, "read", wraps=real_read) as reading,
                    ):
                        with self.assertRaises((ValueError, OSError)):
                            support.read_json(target, limit=64, mutable_snapshot=True)
                        self.assertEqual(opening.call_count, 1)
                        reading.assert_not_called()
                    for fd in acquired:
                        with self.assertRaises(OSError):
                            os.fstat(fd)
            for body in ('{"x":1,"x":2}', '{"x":NaN}'):
                target = root / "invalid-json.json"
                target.write_text(body)
                with patch.object(support.os, "open", wraps=real_open) as opening:
                    with self.assertRaises(ValueError):
                        support.read_json(target, mutable_snapshot=True)
                    self.assertEqual(opening.call_count, 1)

    def test_cell_failure_witness_is_durable_before_canonical_ledger_notification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ledger, witness = root / "first-failure.json", root / "cell-source-failure.json"
            events = []
            real_publish, real_shared = coordinator.publish, coordinator.owner.shared_failure
            position = {"phase": "barrier-receive", "slot": 0}

            def observed_publish(path, body, **kwargs):
                self.assertIsNotNone(budget.first)
                self.assertEqual(budget.limit(), 5_000_000_100)
                self.assertFalse(ledger.exists())
                self.assertEqual(Path(path), witness)
                self.assertEqual(kwargs["limit"], 4096)
                events.append("witness")
                return real_publish(path, body, **kwargs)

            def observed_shared(path, work_end, proposed):
                self.assertTrue(witness.exists())
                self.assertEqual(events, ["witness"])
                events.append("ledger")
                return real_shared(path, work_end, proposed)

            with (
                patch.object(support.time, "monotonic_ns", return_value=100),
                patch.object(support.signal, "setitimer"),
                patch.object(coordinator, "publish", side_effect=observed_publish),
                patch.object(coordinator.owner, "shared_failure", side_effect=observed_shared),
            ):
                budget = support.Budget(
                    1, 1000, lambda proposed: coordinator.cell_failure_witness(ledger, 1000, proposed, budget, position)
                )
                try:
                    raise ValueError("private-message-never-retained")
                except ValueError as error:
                    budget.fail(error)
            body = json.loads(witness.read_bytes())
            self.assertEqual(events, ["witness", "ledger"])
            self.assertEqual(body["source_point"], "currently-handled-exception")
            self.assertEqual(body["exception_type"], "ValueError")
            self.assertEqual((body["phase"], body["slot"]), ("barrier-receive", 0))
            self.assertTrue(body["frames"] and len(body["frames"]) <= 16)
            self.assertTrue(all(type(frame["line"]) is int and frame["line"] > 0 for frame in body["frames"]))
            self.assertNotIn("private-message-never-retained", witness.read_text())
            self.assertEqual(json.loads(ledger.read_bytes())["failure_end_ns"], budget.limit())
            self.assertLessEqual(witness.stat().st_size, 4096)

    def test_cell_failure_witness_adopts_earlier_or_refuses_unreadable_expired_winner(self):
        for kind in ("earlier", "expired", "unreadable", "wrong-end"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                ledger, witness = root / "first-failure.json", root / "cell-source-failure.json"
                cutoff = 500_000_000 if kind == "earlier" else 50
                ledger.write_text(
                    "not-json"
                    if kind == "unreadable"
                    else json.dumps({"work_end_ns": 1001 if kind == "wrong-end" else 1000, "failure_end_ns": cutoff})
                )
                prior = ledger.read_bytes()
                real_publish = coordinator.publish
                current = {}

                def observed_publish(
                    path, body, *, current=current, cutoff=cutoff, real_publish=real_publish, **kwargs
                ):
                    self.assertEqual(current["budget"].limit(), cutoff)
                    return real_publish(path, body, **kwargs)

                with (
                    patch.object(support.time, "monotonic_ns", return_value=100),
                    patch.object(support.signal, "setitimer"),
                    patch.object(coordinator, "publish", side_effect=observed_publish) as publishing,
                    patch.object(
                        coordinator.owner, "shared_failure", side_effect=AssertionError("second ledger")
                    ) as shared,
                ):
                    budget = support.Budget(
                        1,
                        1000,
                        lambda proposed, ledger=ledger, current=current: coordinator.cell_failure_witness(
                            ledger, 1000, proposed, current["budget"], {"phase": "setup", "slot": None}
                        ),
                    )
                    current["budget"] = budget
                    budget.fail(ValueError())
                    if kind == "earlier":
                        self.assertEqual(budget.limit(), cutoff)
                        self.assertTrue(json.loads(witness.read_bytes())["earlier_winner_adopted"])
                        publishing.assert_called_once()
                    else:
                        self.assertLessEqual(budget.limit(), 100)
                        publishing.assert_not_called()
                        self.assertFalse(witness.exists())
                    shared.assert_not_called()
                self.assertEqual(ledger.read_bytes(), prior)

    def test_cell_failure_without_handled_exception_is_unknown_and_never_republishes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ledger, witness = root / "first-failure.json", root / "cell-source-failure.json"
            now = [100]
            with (
                patch.object(support.time, "monotonic_ns", side_effect=lambda: now[0]),
                patch.object(support.signal, "setitimer"),
                patch.object(coordinator, "publish", wraps=coordinator.publish) as publishing,
            ):
                budget = support.Budget(
                    1,
                    1000,
                    lambda proposed: coordinator.cell_failure_witness(
                        ledger, 1000, proposed, budget, {"phase": "setup", "slot": None}
                    ),
                )
                first = budget.fail(ValueError("not-raised-no-source-proof"))
                before, cutoff = witness.read_bytes(), budget.limit()
                now[0] = 200
                self.assertIs(budget.fail(RuntimeError()), first)
                self.assertEqual(budget.limit(), cutoff)
                publishing.assert_called_once()
                self.assertEqual(witness.read_bytes(), before)
            body = json.loads(before)
            self.assertEqual(body["source_point"], "unknown")
            self.assertEqual(body["frames"], [])
            self.assertIsNone(body["slot"])

    def _native_terminal_fixture(self):
        streams = {
            "stdin": types.SimpleNamespace(closed=False),
            "stdout": types.SimpleNamespace(closed=False),
            "stderr": None,
        }
        process = types.SimpleNamespace(
            pid=4321,
            returncode=None,
            **streams,
            poll=Mock(side_effect=AssertionError("competing poll")),
            wait=Mock(side_effect=AssertionError("competing wait")),
        )
        thread = types.SimpleNamespace(is_alive=Mock(return_value=False))
        broker = types.SimpleNamespace(_process=process, cleanup_complete=True)

        def close(**_kwargs):
            process.returncode = 0
            streams["stdin"].closed = streams["stdout"].closed = True

        broker.close_gracefully = Mock(side_effect=close)
        lease = {"process": process, "pid": process.pid, "streams": streams, "thread": thread, "acquired_ns": 10}
        acquisition = {"pid": process.pid, "birth": "owned-original", "group": 777, "executable": {"sha256": "a" * 64}}
        return broker, lease, acquisition

    def test_native_terminal_reads_original_owned_handle_and_requires_complete_graceful_exit(self):
        broker, lease, acquisition = self._native_terminal_fixture()
        receipt = {}
        with (
            patch.object(coordinator, "own_identity", return_value=acquisition) as observer,
            patch.object(support.time, "monotonic_ns", return_value=100),
            patch.object(support.signal, "setitimer"),
        ):
            budget = support.Budget(1, 1000)
            coordinator.close_native_worker(broker, lease, acquisition, budget, receipt)
        self.assertTrue(receipt["validated"])
        self.assertEqual(receipt["returncode"], 0)
        self.assertEqual(receipt["stdio_closed"], {"stdin": True, "stdout": True, "stderr": None})
        self.assertIs(receipt["io_thread_alive"], False)
        self.assertIsNone(receipt["first_failure"])
        observer.assert_called_once_with(lease["pid"], end_ns=1000)
        broker.close_gracefully.assert_called_once()
        self.assertGreater(broker.close_gracefully.call_args.kwargs["timeout_seconds"], 0)
        self.assertLessEqual(broker.close_gracefully.call_args.kwargs["timeout_seconds"], 5)
        lease["process"].poll.assert_not_called()
        lease["process"].wait.assert_not_called()

    def test_native_terminal_refuses_unjoined_nonzero_bool_open_stream_or_thread(self):
        cases = [
            (None, None),
            (-15, None),
            (False, None),
            (0, "stdin"),
            (0, "stdout"),
            (0, "stderr"),
            (0, "thread"),
            (0, "cleanup"),
            (None, "replacement"),
        ]
        for code, defect in cases:
            with self.subTest(code=code, defect=defect):
                broker, lease, acquisition = self._native_terminal_fixture()
                if defect == "stderr":
                    lease["streams"]["stderr"] = types.SimpleNamespace(closed=False)
                receipt = {}

                def incomplete_close(*, code=code, defect=defect, broker=broker, lease=lease, **_kwargs):
                    lease["process"].returncode = code
                    for name, stream in lease["streams"].items():
                        if stream is not None:
                            stream.closed = name != defect
                    lease["thread"].is_alive.return_value = defect == "thread"
                    broker.cleanup_complete = defect != "cleanup"
                    if defect == "replacement":
                        broker._process = types.SimpleNamespace(pid=9999, returncode=0)

                broker.close_gracefully.side_effect = incomplete_close
                with (
                    patch.object(coordinator, "own_identity", return_value=acquisition),
                    patch.object(support.time, "monotonic_ns", return_value=100),
                    patch.object(support.signal, "setitimer"),
                ):
                    budget = support.Budget(1, 1000)
                    with self.assertRaisesRegex(ValueError, "OverheadNativeTerminalIncomplete"):
                        coordinator.close_native_worker(broker, lease, acquisition, budget, receipt)
                    self.assertIs(receipt["returncode"], code)
                    self.assertFalse(receipt["validated"])
                    self.assertEqual(budget.limit(), 5_000_000_100)
                    self.assertEqual(receipt["first_failure"], budget.first)
                broker.close_gracefully.assert_called_once()
                lease["process"].poll.assert_not_called()
                lease["process"].wait.assert_not_called()

    def test_native_terminal_birth_drift_refuses_before_graceful_close(self):
        broker, lease, acquisition = self._native_terminal_fixture()
        receipt = {}
        with (
            patch.object(coordinator, "own_identity", return_value={**acquisition, "birth": "replacement"}),
            patch.object(support.time, "monotonic_ns", return_value=100),
            patch.object(support.signal, "setitimer"),
        ):
            budget = support.Budget(1, 1000)
            with self.assertRaisesRegex(ValueError, "OverheadNativeBirthChanged"):
                coordinator.close_native_worker(broker, lease, acquisition, budget, receipt)
        broker.close_gracefully.assert_not_called()
        self.assertIsNone(receipt["returncode"])
        self.assertFalse(receipt["validated"])
        self.assertFalse(receipt["close_started"])
        self.assertEqual(receipt["preclose"]["birth"], "replacement")

    def test_native_terminal_preserves_original_close_error_and_prior_failure_cutoff(self):
        broker, lease, acquisition = self._native_terminal_fixture()
        original = RuntimeError("synthetic-not-retained-in-receipt")

        def failed_close(**_kwargs):
            lease["process"].returncode = -9
            lease["streams"]["stdin"].closed = lease["streams"]["stdout"].closed = True
            raise original

        broker.close_gracefully.side_effect = failed_close
        receipt, now = {}, [100]
        with (
            patch.object(coordinator, "own_identity") as observer,
            patch.object(support.time, "monotonic_ns", side_effect=lambda: now[0]),
            patch.object(support.signal, "setitimer"),
        ):
            budget = support.Budget(1, 1000)
            first = budget.fail(ValueError())
            cutoff = budget.limit()
            now[0] = 200
            with self.assertRaises(RuntimeError) as raised:
                coordinator.close_native_worker(broker, lease, acquisition, budget, receipt)
            self.assertIs(raised.exception, original)
            self.assertIs(budget.first, first)
            self.assertEqual(budget.limit(), cutoff)
            observer.assert_not_called()
        self.assertEqual(receipt["returncode"], -9)
        self.assertEqual(receipt["close_error_type"], "RuntimeError")
        self.assertTrue(receipt["stdio_closed"]["stdin"])
        self.assertFalse(receipt["validated"])
        self.assertNotIn(str(original), json.dumps(receipt))
        broker.close_gracefully.assert_called_once()
        lease["process"].poll.assert_not_called()
        lease["process"].wait.assert_not_called()

    def test_popen_acquisition_registered_before_identity_failure(self):
        process = types.SimpleNamespace(pid=12345)
        budget = support.Budget(1, 2**63)
        plan = {"source": str(Path(__file__).parent), "python": {"launcher": "/public/python"}}
        registry = []
        with (
            patch.object(coordinator.subprocess, "Popen", return_value=process) as popen,
            patch.object(coordinator, "own_identity", side_effect=ValueError()),
        ):
            with self.assertRaises(ValueError):
                coordinator.Consumer("python", plan, {}, Path("/public/fixture"), budget, registry)
        self.assertEqual(len(registry), 1)
        self.assertIs(registry[0].process, process)
        self.assertEqual(registry[0].acquired_pid, 12345)
        self.assertIs(popen.call_args.kwargs["start_new_session"], False)

    def test_actor_warmup_and_flush_barrier_do_not_assume_event_count(self):
        value = actor.Actor.__new__(actor.Actor)
        value.check = Mock()
        value.compile = Mock(return_value=({"ticket": "synthetic-only"}, "a" * 64))
        value.client = types.SimpleNamespace(forget_ticket=Mock())
        self.assertEqual(value.warmup(), {"status": "ok"})
        self.assertEqual(value.compile.call_count, 2)
        self.assertEqual(value.client.forget_ticket.call_count, 2)

    def test_disabled_factory_is_not_created_and_optional_imports_lazy(self):
        source = Path(actor.__file__).read_text()
        tree = ast.parse(source)
        imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        self.assertFalse(
            any("opentelemetry" in ast.unparse(n) or "telemetry_isolation" in ast.unparse(n) for n in imports)
        )
        self.assertNotIn("broker_load_actor import", source)
        self.assertNotIn("broker_module._result", source)

    def test_provider_export_error_stays_latched(self):
        # Structural fake provider, not an OTEL/native positive or performance proof.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            modules = {}
            reader_holder = []

            def module(name):
                value = types.ModuleType(name)
                value.__file__ = str(root / (name.replace(".", "/") + ".py"))
                modules[name] = value
                return value

            module("opentelemetry")
            module("opentelemetry.sdk")
            metrics = module("opentelemetry.sdk.metrics")
            exports = module("opentelemetry.sdk.metrics.export")
            resources = module("opentelemetry.sdk.resources")
            exports.MetricExporter = type("MetricExporter", (), {})
            exports.MetricExportResult = types.SimpleNamespace(SUCCESS="success", FAILURE="failure")

            class Reader:
                def __init__(self, exporter, **kwargs):
                    reader_holder.append(exporter)

            class Provider:
                def __init__(self, **kwargs):
                    pass

                def get_meter(self, *args):
                    return object()

            exports.PeriodicExportingMetricReader = Reader
            metrics.MeterProvider = Provider
            resources.Resource = lambda descriptor: descriptor
            descriptor = {"sdk_language": "python", "sdk_version": "0.15.0", "runtime_version": "3.14.7"}
            with (
                patch.dict("sys.modules", modules),
                patch.object(meter.importlib.metadata, "version", return_value="1.44.0"),
                patch.object(meter, "own_identity", return_value={"pid": 1, "birth": "synthetic"}),
            ):
                meter.create_meter(
                    {
                        "provider_root": str(root),
                        "directory": str(root),
                        "mode": "healthy",
                        "work_end_ns": "9999999999999999",
                    },
                    descriptor,
                )
                exporter = reader_holder[0]
                bad = types.SimpleNamespace(
                    resource_metrics=[
                        types.SimpleNamespace(resource=types.SimpleNamespace(attributes={"service.name": "forbidden"}))
                    ]
                )
                self.assertEqual(exporter.export(bad), "failure")
                original = (root / "provider-failed.json").read_bytes()
                self.assertEqual(exporter.export(types.SimpleNamespace(resource_metrics=[])), "failure")
                self.assertEqual((root / "provider-failed.json").read_bytes(), original)
                self.assertFalse((root / "aggregate.json").exists())


if __name__ == "__main__":
    unittest.main()
