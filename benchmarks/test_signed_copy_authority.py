"""Owned checkpoint refusals and genuine same-actor authority copy controls."""
from __future__ import annotations

import json
import hashlib
import os
import io
from contextlib import closing
from importlib import util
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
from typing import Any, cast
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import store_restore_authority_handoff as handoff
import provider_signed_bridge as bridge
from durable_acceptance_compaction import private_bytes
from durable_acceptance_fixture import encoded
from store_restore_authority import REFUSALS, specification
from store_restore_authority_copy import OwnedAuthorityActor
from store_state_evidence import encoded as ordered_encoded, permanent_projection, read_state
from test_study_node_compactor import NativeNodeCompactorTransportTests, keep_public_evidence


class AuthorityHandoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="cigar-authority-handoff-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.root.chmod(0o700)
        for name in ("source", "signed", "target"):
            (self.root / name).mkdir(mode=0o700)
            path = self.root / name / "broker.sqlite3"
            path.write_bytes(b"public-synthetic-closed-state")
            path.chmod(0o600)
        self.end = time.monotonic_ns() + 5_000_000_000
        self.source = handoff.read_file(self.root / "source/broker.sqlite3", 1024, self.end)[0]
        self.value = {"schema": "cigar.signed-copy-authority-resume.v1", "nonce": "a" * 64,
            "actor_pid": os.getpid(), "source": self.source,
            "signed_output": handoff.read_file(self.root / "signed/broker.sqlite3", 1024, self.end)[0],
            "target": handoff.read_file(self.root / "target/broker.sqlite3", 1024, self.end)[0]}

    def resumed(self, value: Any = None) -> dict[str, Any]:
        return handoff.resume(self.value if value is None else value, directory=self.root,
            nonce="a" * 64, pid=os.getpid(), source=self.source, end_ns=self.end)

    def test_fresh_complete_source_and_distinct_target_are_joined(self) -> None:
        self.assertEqual(self.resumed(), self.value)

    def test_nonce_and_actual_actor_pid_are_required_before_file_reads(self) -> None:
        for key, value in (("nonce", "b" * 64), ("actor_pid", os.getpid() + 1), ("actor_pid", True)):
            with self.subTest(key=key, value=value), patch.object(handoff, "read_file") as read:
                with self.assertRaisesRegex(ValueError, "AuthorityHandoffResumeJoin"):
                    self.resumed({**self.value, key: value})
                read.assert_not_called()

    def test_source_modification_after_publication_is_refused(self) -> None:
        (self.root / "source/broker.sqlite3").write_bytes(b"modified-public-state")
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffBodyDrift"):
            self.resumed()

    def test_target_modification_after_controller_binding_is_refused(self) -> None:
        (self.root / "target/broker.sqlite3").write_bytes(b"modified-public-target")
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffBodyDrift"):
            self.resumed()

    def test_target_path_and_signed_output_aliases_are_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffPathJoin"):
            self.resumed({**self.value, "target": self.value["signed_output"]})
        for alias in (self.source, self.value["target"]):
            with self.subTest(alias=alias), self.assertRaisesRegex(ValueError, "AuthorityHandoffDistinctOutput"):
                self.resumed({**self.value, "signed_output": alias})

    def test_symlink_and_public_mode_do_not_pass_pin_validation(self) -> None:
        link = self.root / "alias.sqlite3"
        link.symlink_to(self.root / "source/broker.sqlite3")
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffCanonicalFile"):
            handoff.check_pin({**self.source, "path": str(link)}, self.end)
        (self.root / "source/broker.sqlite3").chmod(0o644)
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffPrivateFile"):
            self.resumed()

    def test_mutation_during_open_descriptor_read_is_refused(self) -> None:
        original = os.read
        altered = False
        def changed(fd: int, size: int) -> bytes:
            nonlocal altered
            body = original(fd, size)
            if body and not altered:
                altered = True
                (self.root / "source/broker.sqlite3").write_bytes(b"public-replacement")
            return body
        with patch.object(os, "read", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "AuthorityHandoffFileDrift"):
                handoff.read_file(self.root / "source/broker.sqlite3", 1024, self.end)
        self.assertTrue(altered)

    def test_native_document_digest_uses_original_order_not_sorted_fixture_json(self) -> None:
        document = specification()["document"]
        expected = b'{"id":"fact","source":"facts","text":"Retry at most three times.\\r\\nSynthetic control.\\n","start_line":11}'
        self.assertEqual(ordered_encoded(document), expected)
        self.assertNotEqual(ordered_encoded(document), encoded(document))
        digest = hashlib.sha256(b"cigar.document.v1\0" + ordered_encoded(document)).hexdigest()
        self.assertEqual(digest, '3d9f6a77cd536092d87aab984d373d68016e4abdbcd486ec73338c5e1dbcc6f7')

    def test_duplicate_keys_extra_fields_and_nonfinite_values_refuse(self) -> None:
        for body in (b'{"nonce":"first","nonce":"second"}', b'{"nonce":NaN}'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                handoff.decode(body)
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffResumeJoin"):
            self.resumed({**self.value, "accepted": True})

    def test_noncanonical_or_trailing_frames_are_refused(self) -> None:
        for body in (b'{ "public": true}\n', b'{"public":true}', b'{"public":true}\n{}\n'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                handoff.decode(body)

    def test_publication_has_complete_closed_bytes_before_final_name(self) -> None:
        path = self.root / "ready.json"
        original = os.link
        seen: list[bytes] = []
        def linked(source: Any, target: Any, **kwargs: Any) -> None:
            self.assertFalse(path.exists())
            seen.append(Path(source).read_bytes())
            original(source, target, **kwargs)
        with patch.object(os, "link", side_effect=linked):
            actual = handoff.publish(path, {"public": "complete"})
        self.assertEqual(seen, [b'{"public":"complete"}\n'])
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertEqual(actual, handoff.read_file(path, handoff.LIMIT, self.end)[0])
        self.assertFalse(path.with_name(".ready.json.partial").exists())

    def test_occupied_publication_and_oversize_leave_original_unchanged(self) -> None:
        path = self.root / "ready.json"
        handoff.publish(path, {"public": "original"})
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffOccupiedFile"):
            handoff.publish(path, {"public": "replacement"})
        self.assertEqual(json.loads(path.read_bytes()), {"public": "original"})
        other = self.root / "huge.json"
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffFrameBound"):
            handoff.publish(other, {"public": "x" * handoff.LIMIT})
        self.assertFalse(other.exists())

    def test_original_end_is_not_renewed_and_bad_clock_shapes_refuse(self) -> None:
        spec = {"schema": handoff.PROFILE, "nonce": "a" * 64, "original_end_ns": str(self.end)}
        self.assertEqual(handoff.configuration(spec, self.root), ("a" * 64, self.end))
        for value in (True, self.end, "0", "01", "9223372036854775808"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "AuthorityHandoffClock"):
                handoff.configuration({**spec, "original_end_ns": value}, self.root)
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffOriginalDeadline"):
            handoff.configuration({**spec, "original_end_ns": str(time.monotonic_ns() - 1)}, self.root)

    def test_unclosed_owner_cannot_publish_checkpoint(self) -> None:
        spec = {"schema": handoff.PROFILE, "nonce": "a" * 64, "original_end_ns": str(self.end)}
        with self.assertRaisesRegex(ValueError, "AuthorityHandoffClosedOwnerRequired"):
            handoff.closed_checkpoint(spec, self.root, "b" * 64,
                {"complete": False, "finished_ns": "2", "original_end_ns": "1"})
        self.assertFalse((self.root / "closed-ready.json").exists())

    def test_unicode_public_paths_use_the_same_canonical_encoding(self) -> None:
        path = self.root / "public-é.json"
        value = {"path": str(path), "schema": "public-unicode-unit"}
        handoff.publish(path, value)
        self.assertEqual(handoff.decode(path.read_bytes()), value)
        self.assertIn("é".encode(), path.read_bytes())


class OwnedAuthorityDriverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="cigar-authority-driver-unit-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.root.chmod(0o700)

    def fixture(self) -> tuple[OwnedAuthorityActor, Any]:
        actor = OwnedAuthorityActor.__new__(OwnedAuthorityActor)
        actor.directory = self.root
        actor.started_ns = time.monotonic_ns()
        actor.end_ns = actor.started_ns + 120_000_000_000
        actor.receipt = None
        actor.created_directory = True
        actor.constructor_error_class = None
        actor.finished = False
        actor.reply = None
        actor.ready = None
        actor.command = ["/synthetic/never-executed"]
        actor.configuration = {"signed_copy_handoff": {"nonce": "a" * 64}}
        actor.identity = None
        actor.output = (self.root / "actor-stdout.json").open("xb")
        actor.errors = (self.root / "actor-stderr.log").open("xb")
        for name in ("actor-stdout.json", "actor-stderr.log"):
            (self.root / name).chmod(0o600)
        child = SimpleNamespace(pid=123456, returncode=None, stdin=io.BytesIO(), wait=None)
        actor.child = cast(subprocess.Popen[bytes], child)
        return actor, child

    def test_spawn_failure_closes_private_files_without_pid_signal(self) -> None:
        directory = self.root / "actor"
        primary = OSError("SyntheticOwnedSpawnFailure")
        with patch("store_restore_authority_copy.subprocess.Popen", side_effect=primary), patch(
                "store_restore_authority_copy.os.killpg") as kill:
            with self.assertRaises(OSError) as raised:
                OwnedAuthorityActor(["/synthetic/never-executed"], {}, directory, {})
            self.assertIs(raised.exception, primary)
            kill.assert_not_called()
        for name in ("actor-stdout.json", "actor-stderr.log"):
            self.assertEqual((directory / name).stat().st_mode & 0o777, 0o600)
        receipt = handoff.decode((directory / "actor-disposition.json").read_bytes())
        self.assertIs(receipt["child_launched"], False)
        self.assertIsNone(receipt["pid"])
        self.assertIs(receipt["streams_closed"], True)
        self.assertEqual(receipt["constructor_error_class"], "OSError")

    def test_occupied_directory_refuses_before_spawn_or_overwrite(self) -> None:
        directory = self.root / "actor"
        directory.mkdir(mode=0o700)
        sentinel = directory / "original.txt"
        sentinel.write_text("public-original")
        with patch("store_restore_authority_copy.subprocess.Popen") as spawn:
            with self.assertRaises(FileExistsError):
                OwnedAuthorityActor(["/synthetic/never-executed"], {}, directory, {})
            spawn.assert_not_called()
        self.assertEqual(list(directory.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_text(), "public-original")

    def test_nonzero_terminal_is_refused_without_reaping_or_trusting_json(self) -> None:
        actor, child = self.fixture()
        with patch("store_restore_authority_copy.os.waitid", return_value=SimpleNamespace(
                si_code=os.CLD_EXITED, si_status=7)):
            with self.assertRaisesRegex(ValueError, "AuthorityActorOriginalTerminal"):
                actor.finish()
        self.assertIs(actor.finished, False)
        self.assertIsNone(child.returncode)
        assert actor.output is not None and actor.errors is not None
        actor.output.close()
        actor.errors.close()

    def test_signal_error_still_reaps_and_retains_original_error(self) -> None:
        actor, child = self.fixture()
        calls: list[float] = []
        def waited(*, timeout: float) -> int:
            calls.append(timeout)
            child.returncode = 1
            return 1
        child.wait = waited
        primary = PermissionError("SyntheticOwnedSignalFailure")
        with patch("store_restore_authority_copy.os.waitid", return_value=SimpleNamespace(
                si_code=os.CLD_EXITED, si_status=1)), patch(
                "store_restore_authority_copy.os.killpg", side_effect=primary):
            with self.assertRaises(PermissionError) as raised:
                actor.close()
            self.assertIs(raised.exception, primary)
        self.assertEqual(len(calls), 1)
        self.assertLessEqual(calls[0], 5)
        assert actor.receipt is not None
        self.assertIs(actor.receipt["reaped"], True)
        self.assertIs(actor.receipt["streams_closed"], True)
        self.assertIs(actor.receipt["cleanup_complete"], False)
        self.assertEqual(actor.receipt["error_class"], "PermissionError")

    def test_secondary_wait_error_cannot_replace_signal_error(self) -> None:
        actor, child = self.fixture()
        primary = PermissionError("SyntheticOwnedSignalFailure")
        def waited(*, timeout: float) -> int:
            raise TimeoutError("SyntheticOwnedWaitFailure")
        child.wait = waited
        with patch("store_restore_authority_copy.os.waitid", return_value=SimpleNamespace(
                si_code=os.CLD_EXITED, si_status=1)), patch(
                "store_restore_authority_copy.os.killpg", side_effect=primary):
            with self.assertRaises(PermissionError) as raised:
                actor.close()
            self.assertIs(raised.exception, primary)
        assert actor.receipt is not None
        self.assertEqual(actor.receipt["secondary_error_classes"], ["TimeoutError"])
        self.assertIs(actor.receipt["reaped"], False)

    def test_known_closed_workers_allow_terminal_reap_without_group_signal(self) -> None:
        actor, child = self.fixture()
        actor.reply = {"status": "ok", "owner_closed": True, "public_epochs": {"new": "public-epoch"},
            "owner_closures": [{"complete": True, "worker_returncode": 0,
            "reader_alive": False, "streams_closed": True} for _ in range(2)]}
        def waited(*, timeout: float) -> int:
            child.returncode = 0
            return 0
        child.wait = waited
        with patch("store_restore_authority_copy.os.waitid", return_value=SimpleNamespace(
                si_code=os.CLD_EXITED, si_status=0)), patch("store_restore_authority_copy.os.killpg") as kill:
            actor.close()
            kill.assert_not_called()
        first = actor.receipt
        with patch("store_restore_authority_copy.os.waitid") as waited_again:
            actor.close()
            waited_again.assert_not_called()
        self.assertIs(first, actor.receipt)
        assert first is not None
        self.assertIs(first["known_workers_closed"], True)
        self.assertEqual(int(first["original_cleanup_end_ns"]) - int(first["cleanup_started_ns"]), 5_000_000_000)

    def test_failed_source_phase_one_known_worker_can_be_closed_without_signal(self) -> None:
        actor, child = self.fixture()
        actor.reply = {"status": "error", "owner_closed": True, "owner_closures": [{"complete": True}],
            "worker_observations": [{"pid": 1234, "terminal": {"code": 0, "signal": None},
                "streams_closed": True}]}
        def waited(*, timeout: float) -> int:
            child.returncode = 1
            return 1
        child.wait = waited
        with patch("store_restore_authority_copy.os.waitid", return_value=SimpleNamespace(
                si_code=os.CLD_EXITED, si_status=1)), patch("store_restore_authority_copy.os.killpg") as kill:
            actor.close()
            kill.assert_not_called()
        assert actor.receipt is not None
        self.assertIs(actor.receipt["known_workers_closed"], True)
        self.assertIs(actor.receipt["work_completed"], False)
        self.assertEqual(actor.receipt["returncode"], 1)

    def test_partial_or_extra_workers_never_qualify_known_closure(self) -> None:
        actor, _ = self.fixture()
        good = {"pid": 1234, "terminal": {"code": 0, "signal": None}, "streams_closed": True}
        actor.reply = {"status": "error", "owner_closed": True, "owner_closures": [{"complete": True}],
            "worker_observations": [good]}
        self.assertIs(actor.workers_closed(), True)
        controls: list[dict[str, Any]] = [{"status": "ok"}, {"owner_closed": False}, {"worker_observations": []},
                {"worker_observations": [good, good]}, {"public_epochs": {"new": "reopened"}},
                {"worker_observations": [{**good, "streams_closed": False}]}]
        for changes in controls:
            with self.subTest(changes=changes):
                original = actor.reply
                actor.reply = {**original, **changes}
                self.assertIs(actor.workers_closed(), False)
                actor.reply = original
        assert actor.output is not None and actor.errors is not None
        actor.output.close()
        actor.errors.close()

    def test_expired_original_pause_refuses_before_kernel_observation(self) -> None:
        actor, _ = self.fixture()
        actor.end_ns = time.monotonic_ns() - 1
        with patch("store_restore_authority_copy.os.waitid") as observe:
            with self.assertRaisesRegex(ValueError, "AuthorityHandoffOriginalDeadline"):
                actor.checkpoint()
            observe.assert_not_called()
        assert actor.output is not None and actor.errors is not None
        actor.output.close()
        actor.errors.close()

    def test_resume_is_single_use_and_retains_first_complete_frame(self) -> None:
        actor, child = self.fixture()
        for name in ("source", "signed", "target"):
            (self.root / name).mkdir(mode=0o700)
            path = self.root / name / "broker.sqlite3"
            path.write_bytes(b"public-state")
            path.chmod(0o600)
        source = handoff.read_file(self.root / "source/broker.sqlite3", 1024, actor.end_ns)[0]
        signed = handoff.read_file(self.root / "signed/broker.sqlite3", 1024, actor.end_ns)[0]
        target = handoff.read_file(self.root / "target/broker.sqlite3", 1024, actor.end_ns)[0]
        actor.ready = {"nonce": "a" * 64, "source": source}
        with patch("store_restore_authority_copy.os.waitid", return_value=None):
            actor.resume(signed, target)
            first = (self.root / "resume.json").read_bytes()
            with self.assertRaisesRegex(ValueError, "AuthorityHandoffOccupiedFile"):
                actor.resume(signed, target)
        self.assertEqual((self.root / "resume.json").read_bytes(), first)
        self.assertEqual(handoff.decode(first)["actor_pid"], child.pid)
        assert actor.output is not None and actor.errors is not None
        actor.output.close()
        actor.errors.close()

    def test_checkpoint_foreign_pid_cannot_confer_live_identity(self) -> None:
        actor, child = self.fixture()
        handoff.publish(self.root / "closed-ready.json", {
            "schema": "cigar.signed-copy-authority-closed.v1", "nonce": "a" * 64,
            "actor_pid": child.pid + 1, "old_epoch": "b" * 64, "source": {},
            "closed_ns": str(time.monotonic_ns()), "cleanup": {},
            "scope": "public-owned-fixture-checkpoint-not-admission"})
        with patch("store_restore_authority_copy.observer.observe") as observe:
            with self.assertRaisesRegex(ValueError, "AuthorityActorClosedCheckpointJoin"):
                actor.checkpoint()
            observe.assert_not_called()
        assert actor.output is not None and actor.errors is not None
        actor.output.close()
        actor.errors.close()


class SignedCopyAuthorityTests(unittest.TestCase):
    """Real issued handles stay in one actor across verified copy and restore."""
    def test_genuine_v1_python_old_authority(self) -> None:
        self.same_actor_copy(1, "python")

    def test_genuine_v3_python_old_authority(self) -> None:
        self.same_actor_copy(3, "python")

    def test_genuine_v1_node_old_authority(self) -> None:
        self.same_actor_copy(1, "node")

    def test_genuine_v3_node_old_authority(self) -> None:
        self.same_actor_copy(3, "node")

    def closed_state(self, database: Path) -> tuple[dict[str, Any], dict[str, Any]]:
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
            state, layout = read_state(connection)
        return state, layout

    def owner_closures(self, reply: dict[str, Any], sdk: str) -> None:
        self.assertEqual(len(reply["owner_closures"]), 2)
        for row in reply["owner_closures"]:
            self.assertIs(row["complete"], True)
            self.assertIsNone(row["error_class"])
            self.assertEqual(int(row["original_end_ns"]) - int(row["started_ns"]), 5_000_000_000)
            self.assertLessEqual(int(row["finished_ns"]), int(row["original_end_ns"]))
            if sdk == "python":
                self.assertEqual(row["worker_returncode"], 0)
                self.assertIs(row["reader_alive"], False)
                self.assertIs(row["streams_closed"], True)
        if sdk == "node":
            self.assertEqual(len(reply["worker_observations"]), 2)
            for row in reply["worker_observations"]:
                self.assertIs(type(row["pid"]), int)
                self.assertEqual(row["terminal"]["code"], 0)
                self.assertIsNone(row["terminal"]["signal"])
                self.assertIs(row["streams_closed"], True)

    def same_actor_copy(self, codec: int, sdk: str) -> None:
        path = os.environ.get("CIGAR_CLOSED_COPY_ACTIVATION_CONFIG")
        if path is None:
            self.skipTest("Explicit pinned installed SDK configuration required")
        assert path is not None
        config: dict[str, Any] = json.loads(Path(path).read_bytes())
        records = os.environ.get("CIGAR_PROVIDER_BRIDGE_RECORDS")
        if records is None:
            raise ValueError("ExplicitPublicRecordDirectoryRequired")
        root = Path(records) / (self._testMethodName + "-authority")
        root.mkdir(mode=0o700)
        directory = root / "actor"
        fixture = specification()
        fixture["expectation"]["state"]["domain"] = "fixture"
        mode = "sqlite-rows.v1" if codec == 3 else "sqlite-checkpoint.v1"
        actors = Path(__file__).resolve().parent
        worker = os.environ.get("CIGAR_COMPACTOR_TEST_WORKER")
        if worker is None:
            raise ValueError("ExplicitInstalledWorkerRequired")
        inputs = {"domain": "fixture", "document": fixture["document"],
            "provenance": fixture["provenance"], "sdk": config[sdk + "_sdk"],
            "source_worker": worker, "worker": worker, "storage_mode": mode,
            "operation": "restore", "target_mode": mode}
        command = ([config["python"], "-I", "-B", str(actors / "store_restore_authority_actor.py")]
            if sdk == "python" else [config["node"], str(actors / "store_restore_authority_actor.mjs")])
        environment = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(root), "LC_ALL": "C.UTF-8"}
        actor = OwnedAuthorityActor(command, inputs, directory, environment)
        attempts: list[dict[str, Any]] = []
        outcomes: dict[str, Any] = {}
        primary: BaseException | None = None
        try:
            ready = actor.checkpoint()
            cleanup = ready["cleanup"]
            self.assertIs(cleanup["complete"], True)
            self.assertEqual(int(cleanup["original_end_ns"]) - int(cleanup["started_ns"]), 5_000_000_000)
            self.assertLessEqual(int(cleanup["finished_ns"]), int(cleanup["original_end_ns"]))
            if sdk == "python":
                self.assertEqual(cleanup["worker_returncode"], 0)
                self.assertIs(cleanup["reader_alive"], False)
                self.assertIs(cleanup["streams_closed"], True)
            else:
                self.assertEqual(len(cleanup["workers"]), 1)
                worker_receipt = cleanup["workers"][0]
                self.assertEqual(worker_receipt["terminal"]["code"], 0)
                self.assertIsNone(worker_receipt["terminal"]["signal"])
                self.assertIs(worker_receipt["streams_closed"], True)
            source = Path(ready["source"]["path"])
            state, layout = self.closed_state(source)
            self.assertEqual(state["prior_epoch"], ready["old_epoch"])
            self.assertEqual(permanent_projection(state), fixture["expectation"]["state"])
            outcomes["source_closed"] = {"ready": ready, "state": state, "layout": layout,
                "binding": bridge.binding(source, time.monotonic() + 5)}
            copier = NativeNodeCompactorTransportTests("test_native_compactor_copy_request_has_signed_release")
            copier._testMethodName = self._testMethodName + "-signed-copy"
            self.addCleanup(copier.doCleanups)
            copy = copier.owned_transport("compactor-copy", codec=codec, closed_source=source,
                                         closed_expectation=fixture["expectation"])
            outcomes["signed_copy"] = {**copy, "root": str(copy["root"]),
                "paths": {name: str(value) for name, value in copy["paths"].items()}}
            output_pin = bridge.binding(copy["paths"]["output"], time.monotonic() + 5)
            self.assertEqual(output_pin, handoff.check_pin(output_pin, actor.end_ns))
            self.assertEqual(handoff.check_pin(ready["source"], actor.end_ns), ready["source"])
            # The native signed output remains immutable; restore writes a new
            # destination and cannot reinterpret SDK-mutated bytes as copy proof.
            restore_input = root / "restore-input.json"
            private_bytes(restore_input, encoded({"worker": worker, "codec": codec,
                "source": str(copy["paths"]["output"].parent), "directory": str(directory / "target")}), 65536)
            tool = actors.parent / "tools/installed_sdk_qualification.py"
            module = util.spec_from_file_location("genuine_authority_owned_collector", tool)
            assert module is not None and module.loader is not None
            collector = util.module_from_spec(module)
            module.loader.exec_module(collector)
            restored = collector.run([config["python"], "-I", "-B", str(actors / "compact_copy_restore.py"),
                str(restore_input)], root, environment, root / "restore.log", attempts, timeout=20)
            restore_reply = json.loads(restored)
            self.assertEqual(restore_reply["returncode"], 0)
            self.assertTrue(restore_reply["cleanup"]["reaped"])
            self.assertTrue(restore_reply["cleanup"]["streams_closed"])
            outcomes["unsigned_restore"] = restore_reply
            target = directory / "target/broker.sqlite3"
            target_pin = bridge.binding(target, time.monotonic() + 5)
            before, before_layout = self.closed_state(target)
            self.assertEqual(permanent_projection(before), fixture["expectation"]["state"])
            outcomes["restored_before_activation"] = {"state": before, "layout": before_layout, "binding": target_pin}
            actor.resume(output_pin, target_pin)
            reply = actor.finish()
            actor.close()
            self.assertIsNotNone(actor.receipt)
            assert actor.receipt is not None
            self.assertEqual(actor.receipt["returncode"], 0)
            self.assertIs(actor.receipt["reaped"], True)
            self.assertIs(actor.receipt["streams_closed"], True)
            self.assertIs(actor.receipt["cleanup_complete"], True)
            self.assertIs(actor.receipt["known_workers_closed"], True)
            self.assertEqual(int(actor.receipt["original_cleanup_end_ns"]) -
                int(actor.receipt["cleanup_started_ns"]), 5_000_000_000)
            self.assertLessEqual(int(actor.receipt["finished_ns"]), int(actor.receipt["original_cleanup_end_ns"]))
            outcomes["same_actor_result"] = reply
            self.assertEqual(reply["error_code"], None)
            self.assertIs(reply["owner_closed"], True)
            self.owner_closures(reply, sdk)
            epochs = reply["public_epochs"]
            self.assertEqual(epochs["actor_pid"], actor.process.pid)
            self.assertEqual(epochs["old"], ready["old_epoch"])
            self.assertNotEqual(epochs["old"], epochs["new"])
            self.assertNotEqual(before["prior_epoch"], epochs["new"])
            self.assertEqual(epochs["old_source_revision"], {"epoch": epochs["old"], "version": "1"})
            self.assertEqual(epochs["new_source_revision"], {"epoch": epochs["new"], "version": "1"})
            operations = reply["operations"]
            self.assertEqual(len(operations), len(REFUSALS) + 2)
            self.assertEqual(operations[0], {"stage": "authority-prepared", "proposal_pending": True,
                "staging_documents": 1, "review_released": True, "binding_current_epoch": True})
            for row, (stage, code) in zip(operations[1:-1], REFUSALS.items(), strict=True):
                self.assertEqual(row["stage"], stage)
                self.assertEqual(row["code"], code)
                self.assertEqual(row["error_class"], "LocalBrokerError")
                self.assertIs(row["dispatched"], False if stage == "old-grant" else None)
            fresh = operations[-1]
            self.assertEqual(fresh["stage"], "fresh-context")
            self.assertIs(fresh["fresh_epoch"], True)
            self.assertIs(fresh["old_staging_abort"], False)
            self.assertIs(fresh["new_review_release"], True)
            self.assertIs(fresh["new_handoff_consumed_once"], True)
            self.assertEqual(len(fresh["documents"]), 1)
            document = fixture["document"]
            citation = fresh["documents"][0]["citation"]
            self.assertEqual(fresh["documents"][0]["text"], document["text"])
            self.assertEqual(citation["node_id"], document["id"])
            self.assertEqual(citation["source"], document["source"])
            self.assertEqual((citation["start_line"], citation["end_line"]), (11, 12))
            self.assertEqual(citation["document_digest"], hashlib.sha256(b"cigar.document.v1\0" + ordered_encoded(document)).hexdigest())
            self.assertEqual(reply["sources"]["facts"]["provenance"], fixture["provenance"])
            final, final_layout = self.closed_state(target)
            self.assertEqual(final["prior_epoch"], epochs["new"])
            self.assertEqual(permanent_projection(final), fixture["expectation"]["state"])
            outcomes["activated_closed"] = {"state": final, "layout": final_layout,
                "binding": bridge.binding(target, time.monotonic() + 5)}
            self.assertEqual(handoff.check_pin(ready["source"], actor.end_ns), ready["source"])
            self.assertEqual(bridge.binding(copy["paths"]["output"], time.monotonic() + 5), output_pin)
        except BaseException as error:
            primary = error
            raise
        finally:
            secondary: BaseException | None = None
            try:
                actor.close()
            except BaseException as error:
                secondary = error
            # Store only public state/process receipts; no authority handle is
            # exported by either actor or by this orchestrator.
            for label, value in (("same-actor-copy-outcomes", outcomes), ("unsigned-restore-attempts", attempts)):
                try:
                    keep_public_evidence(root, label, value)
                except BaseException as error:
                    if secondary is None:
                        secondary = error
            if primary is not None and secondary is not None:
                primary.add_note("Owned authority secondary: " + type(secondary).__name__)
            if primary is None and secondary is not None:
                raise secondary


if __name__ == "__main__":
    unittest.main()
