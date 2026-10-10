"""Import isolation controls; these tests issue no SDK authority."""
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import ModuleType
from typing import Any
import unittest

from store_restore_authority_upgrade import SdkSwitch, aliases, close_versioned_owner
from store_restore_authority_upgrade_study import UpgradeActor, CASES, store_path, decode_actor_stdout


class UpgradeIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.switch = SdkSwitch()
        self.addCleanup(self.restore)

    def restore(self) -> None:
        # Deliberate drift fixtures are removed by their own finally blocks.
        self.switch.restore()

    def package(self, name: str, version: str) -> Path:
        root = Path(self.directory.name).resolve() / name
        package = root / "cigar_sdk"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text(
            "from .broker import LocalContextBroker, LocalContextClient, LocalBrokerConnection\n")
        (package / "local_runtime.py").write_text(f"LOCAL_CONTEXT_CORE_VERSION = {version!r}\n")
        (package / "broker.py").write_text(
            "from .local_runtime import LOCAL_CONTEXT_CORE_VERSION\n"
            "class LocalContextBroker: pass\nclass LocalContextClient: pass\nclass LocalBrokerConnection: pass\n")
        return root

    def owner(self, sdk: ModuleType) -> Any:
        owner = sdk.LocalContextBroker()
        owner._process = subprocess.Popen([sys.executable, "-I", "-c", "pass"],
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(self.cleanup_process, owner._process)
        owner._process.wait(timeout=2)
        for stream in (owner._process.stdin, owner._process.stdout):
            assert stream is not None
            stream.close()
        owner._thread = threading.Thread(target=lambda: None)
        owner._thread.start()
        owner._thread.join(timeout=2)
        owner.cleanup_complete = True
        return owner

    @staticmethod
    def cleanup_process(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=2)
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()

    def test_closed_owned_process_switch_retains_old_globals(self) -> None:
        old = self.switch.load(self.package("old", "0.14.0"), "0.14.0")
        old_modules = aliases()
        owner = self.owner(old)
        new = self.switch.load(self.package("new", "0.15.0"), "0.15.0", previous_owner=owner)
        self.assertIsNot(old.LocalContextBroker, new.LocalContextBroker)
        self.assertEqual(old_modules["cigar_sdk.broker"].LOCAL_CONTEXT_CORE_VERSION, "0.14.0")
        self.assertEqual(aliases()["cigar_sdk.broker"].LOCAL_CONTEXT_CORE_VERSION, "0.15.0")
        self.assertIs(self.switch.retained[-1]["cigar_sdk.broker"], old_modules["cigar_sdk.broker"])

    def test_boolean_is_not_owner_proof(self) -> None:
        self.switch.load(self.package("old", "0.14.0"), "0.14.0")
        with self.assertRaisesRegex(ValueError, "AuthorityUpgradePriorOwner"):
            self.switch.load(self.package("new", "0.15.0"), "0.15.0", previous_owner=True)

    def test_unclosed_pipe_refuses_switch(self) -> None:
        old = self.switch.load(self.package("old", "0.14.0"), "0.14.0")
        owner = self.owner(old)
        with tempfile.TemporaryFile() as stream:
            owner._process.stdout = stream
            with self.assertRaisesRegex(ValueError, "AuthorityUpgradeLiveOwner"):
                self.switch.load(self.package("new", "0.15.0"), "0.15.0", previous_owner=owner)

    def test_unknown_lazy_alias_refuses_before_rebinding(self) -> None:
        old = self.switch.load(self.package("old", "0.14.0"), "0.14.0")
        sys.modules["cigar_sdk.unknown"] = ModuleType("cigar_sdk.unknown")
        try:
            with self.assertRaisesRegex(ValueError, "AuthorityUpgradeAliasDrift"):
                self.switch.load(self.package("new", "0.15.0"), "0.15.0")
            self.assertIs(sys.modules["cigar_sdk"], old)
        finally:
            del sys.modules["cigar_sdk.unknown"]

    def test_wrong_core_rolls_back_original_aliases(self) -> None:
        old = self.switch.load(self.package("old", "0.14.0"), "0.14.0")
        original = aliases()
        with self.assertRaisesRegex(ValueError, "AuthorityUpgradeCoreIdentity"):
            self.switch.load(self.package("wrong", "0.14.0"), "0.15.0", previous_owner=self.owner(old))
        self.assertEqual(aliases(), original)

    def test_legacy_failure_cleanup_uses_matching_api(self) -> None:
        class LegacyOwner:
            def __init__(self) -> None:
                self.process = subprocess.Popen([sys.executable, "-I", "-c", "import time;time.sleep(10)"])

            def close(self) -> None:
                self.process.kill()
                self.process.wait(timeout=2)

        owner = LegacyOwner()
        self.addCleanup(self.cleanup_process, owner.process)
        close_versioned_owner(owner, "0.14.0", time.monotonic_ns() + 5_000_000_000)
        self.assertEqual(owner.process.returncode, -9)

    def test_expired_cleanup_never_calls_owner(self) -> None:
        class Owner:
            def close(self) -> None:
                raise AssertionError("expired owner must not be touched")

        with self.assertRaisesRegex(ValueError, "AuthorityUpgradeOwnerCleanupDeadline"):
            close_versioned_owner(Owner(), "0.14.0", time.monotonic_ns() - 1)


class UpgradeDispositionTests(unittest.TestCase):
    def actor(self) -> UpgradeActor:
        actor = object.__new__(UpgradeActor)
        actor.configuration = {"upgrade_profile": {"source_core_version": "0.14.0"}}
        actor.reply = {"status": "ok", "owner_closed": True, "public_epochs": {"new": "b" * 64},
                       "owner_closures": [self.row("0.14.0", -9), self.row("0.15.0", 0)]}
        return actor

    @staticmethod
    def row(version: str, code: int) -> dict[str, Any]:
        return {"complete": True, "core_version": version,
                "close_kind": "legacy-forced" if version == "0.14.0" else "graceful",
                "worker_returncode": code, "reader_alive": False, "streams_closed": True,
                "started_ns": "100", "original_end_ns": "5000000100", "finished_ns": "200", "error_class": None}

    def test_original_three_conditions_preserved(self) -> None:
        self.assertEqual([row[0] for row in CASES], ["checkpoint-restore", "rows-restore", "checkpoint-migrate"])
        self.assertEqual([row[1] for row in CASES], ["reference", "candidate", "reference"])

    def test_owned_actor_directory_is_actual_store_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            actor = Path(temporary).resolve() / "case" / "actor"
            for name in ("source", "backup", "target"):
                actual = actor / name / "broker.sqlite3"
                actual.parent.mkdir(parents=True)
                actual.write_bytes(name.encode())
                self.assertEqual(store_path(actor, name).read_bytes(), name.encode())
                self.assertFalse((actor.parent / name / "broker.sqlite3").exists())
            with self.assertRaisesRegex(ValueError, "AuthorityUpgradeStoreRole"):
                store_path(actor, "../foreign")

    def test_version_specific_closed_workers(self) -> None:
        self.assertTrue(self.actor().workers_closed())

    def test_unexpected_legacy_graceful_exit_rejected(self) -> None:
        actor = self.actor()
        assert actor.reply is not None
        actor.reply["owner_closures"][0]["worker_returncode"] = 0
        self.assertFalse(actor.workers_closed())

    def test_new_window_or_cleanup_overrun_rejected(self) -> None:
        for key, value in (("original_end_ns", "10000000100"), ("finished_ns", "5000000101")):
            actor = self.actor()
            assert actor.reply is not None
            actor.reply["owner_closures"][0][key] = value
            self.assertFalse(actor.workers_closed())

    def test_missing_second_worker_is_not_success(self) -> None:
        actor = self.actor()
        assert actor.reply is not None
        actor.reply["owner_closures"].pop()
        self.assertFalse(actor.workers_closed())


class UpgradeActorWireTests(unittest.TestCase):
    def test_ordered_actor_json_is_not_checkpoint_canonical(self) -> None:
        self.assertEqual(decode_actor_stdout(b'{"status":"ok","error_code":null}\n'),
                         {"status": "ok", "error_code": None})

    def test_duplicates_nonfinite_and_multiple_frames_refuse(self) -> None:
        for body in (b'{"x":1,"x":2}\n', b'{"x":{"a":1,"a":2}}\n',
                     b'{"x":NaN}\n', b'{"x":Infinity}\n', b'{"x":1e999}\n',
                     b'{}\n{}\n', b'{} {}\n', b'[]\n', b'{}', b'\xff\n'):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    decode_actor_stdout(body)

    def test_size_bound_refuses(self) -> None:
        with self.assertRaisesRegex(ValueError, "AuthorityUpgradeActorFrame"):
            decode_actor_stdout(b'{"x":"' + b'x' * 65536 + b'"}\n')


if __name__ == "__main__":
    unittest.main()
