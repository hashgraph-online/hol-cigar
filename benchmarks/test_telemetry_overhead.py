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

import telemetry_overhead as coordinator
import telemetry_overhead_actor as actor
import telemetry_overhead_meter as meter
import telemetry_overhead_support as support


class Contracts(unittest.TestCase):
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
